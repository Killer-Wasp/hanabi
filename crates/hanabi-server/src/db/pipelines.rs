use std::collections::{HashMap, HashSet};

use hanabi_common::decode::{
    default_hanabi_routing_bundle, list_builtin_pipelines, validate_pipeline_yaml,
};
use hanabi_common::dto::{
    CreatePipelineRequest, PipelineBundleItem, PipelineRoutingBundle, PipelineSummary,
    SchemaPipelineBinding, UpdatePipelineRequest, UpdatePipelineRoutingRequest,
};
use sqlx_core::query::query;
use sqlx_core::row::Row;
use sqlx_core::types::Json;
use sqlx_postgres::{PgPool, PgRow, Postgres};
use uuid::Uuid;

use crate::error::ApiError;

fn map_pipeline_row(row: &PgRow) -> Result<PipelineSummary, ApiError> {
    Ok(PipelineSummary {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        yaml_content: row.try_get("yaml_content")?,
        priority: row.try_get("priority")?,
        enabled: row.try_get("enabled")?,
        version: row.try_get("version")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

async fn bump_routing_version(pool: &PgPool) -> Result<(), ApiError> {
    query::<Postgres>(
        "UPDATE pipeline_routing_config SET version = version + 1, updated_at = now() WHERE id = 1",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Ensures the singleton `pipeline_routing_config` row exists with default Hanabi bindings.
///
/// # Errors
///
/// Returns an error if inserting the default routing row fails.
pub async fn ensure_default_pipeline_routing(pool: &PgPool) -> anyhow::Result<()> {
    let defaults = default_hanabi_routing_bundle();
    query::<Postgres>(
        r#"
        INSERT INTO pipeline_routing_config (id, bindings, default_pipelines, aliases, version)
        VALUES (1, $1, $2, $3, 1)
        ON CONFLICT (id) DO NOTHING
        "#,
    )
    .bind(Json(&defaults.bindings))
    .bind(&defaults.default_pipelines)
    .bind(Json(&defaults.aliases))
    .execute(pool)
    .await?;
    Ok(())
}

/// Lists all stored custom `rsigma` processing pipelines ordered by priority and name.
///
/// # Errors
///
/// Returns [`ApiError`] if the database query or row mapping fails.
pub async fn list_pipelines(pool: &PgPool) -> Result<Vec<PipelineSummary>, ApiError> {
    let rows =
        query::<Postgres>("SELECT * FROM processing_pipelines ORDER BY priority ASC, name ASC")
            .fetch_all(pool)
            .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(map_pipeline_row(&row)?);
    }
    Ok(out)
}

/// Fetches a single custom processing pipeline by UUID.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if no pipeline exists with `id`.
pub async fn get_pipeline(pool: &PgPool, id: Uuid) -> Result<PipelineSummary, ApiError> {
    let row = query::<Postgres>("SELECT * FROM processing_pipelines WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("pipeline {id} not found")))?;
    map_pipeline_row(&row)
}

/// Validates and creates a new custom `rsigma` processing pipeline.
///
/// # Errors
///
/// Returns [`ApiError::Unprocessable`] if YAML parsing fails, or a database error on insert failure.
pub async fn create_pipeline(
    pool: &PgPool,
    req: CreatePipelineRequest,
) -> Result<PipelineSummary, ApiError> {
    let (name, priority) = validate_pipeline_yaml(&req.yaml_content)
        .map_err(|err| ApiError::Unprocessable(format!("invalid pipeline YAML: {err}"), None))?;

    let description = req.description.unwrap_or_default();
    let enabled = req.enabled.unwrap_or(true);

    let row = query::<Postgres>(
        r#"
        INSERT INTO processing_pipelines (name, description, yaml_content, priority, enabled)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING *
        "#,
    )
    .bind(&name)
    .bind(&description)
    .bind(&req.yaml_content)
    .bind(priority)
    .bind(enabled)
    .fetch_one(pool)
    .await?;

    bump_routing_version(pool).await?;
    map_pipeline_row(&row)
}

/// Updates an existing custom processing pipeline and bumps the routing version.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if `id` is missing or [`ApiError::Unprocessable`] if YAML is invalid.
pub async fn update_pipeline(
    pool: &PgPool,
    id: Uuid,
    req: UpdatePipelineRequest,
) -> Result<PipelineSummary, ApiError> {
    let existing = get_pipeline(pool, id).await?;
    let yaml_content = req.yaml_content.unwrap_or(existing.yaml_content);
    let (name, priority) = validate_pipeline_yaml(&yaml_content)
        .map_err(|err| ApiError::Unprocessable(format!("invalid pipeline YAML: {err}"), None))?;
    let description = req.description.unwrap_or(existing.description);
    let enabled = req.enabled.unwrap_or(existing.enabled);

    let row = query::<Postgres>(
        r#"
        UPDATE processing_pipelines
        SET name = $2,
            description = $3,
            yaml_content = $4,
            priority = $5,
            enabled = $6,
            version = version + 1,
            updated_at = now()
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(id)
    .bind(&name)
    .bind(&description)
    .bind(&yaml_content)
    .bind(priority)
    .bind(enabled)
    .fetch_one(pool)
    .await?;

    bump_routing_version(pool).await?;
    map_pipeline_row(&row)
}

/// Deletes a custom processing pipeline by UUID and bumps the routing version.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if no pipeline exists with `id`.
pub async fn delete_pipeline(pool: &PgPool, id: Uuid) -> Result<(), ApiError> {
    let res = query::<Postgres>("DELETE FROM processing_pipelines WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound(format!("pipeline {id} not found")));
    }
    bump_routing_version(pool).await?;
    Ok(())
}

/// Loads the active [`PipelineRoutingBundle`] containing enabled custom pipelines, bindings, and aliases.
///
/// # Errors
///
/// Returns [`ApiError`] if querying PostgreSQL fails.
pub async fn get_pipeline_routing_bundle(pool: &PgPool) -> Result<PipelineRoutingBundle, ApiError> {
    let pipe_rows = query::<Postgres>(
        "SELECT id, name, description, yaml_content, priority, version FROM processing_pipelines WHERE enabled = TRUE ORDER BY priority ASC, name ASC",
    )
    .fetch_all(pool)
    .await?;

    let mut pipelines = Vec::with_capacity(pipe_rows.len());
    for row in pipe_rows {
        pipelines.push(PipelineBundleItem {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            description: row.try_get("description")?,
            yaml_content: row.try_get("yaml_content")?,
            priority: row.try_get("priority")?,
            version: row.try_get("version")?,
        });
    }

    let routing_row = query::<Postgres>(
        "SELECT bindings, default_pipelines, aliases, version, schema_yaml FROM pipeline_routing_config WHERE id = 1",
    )
    .fetch_optional(pool)
    .await?;

    let Some(row) = routing_row else {
        let mut fallback = default_hanabi_routing_bundle();
        fallback.pipelines = pipelines;
        return Ok(fallback);
    };

    let bindings_val: serde_json::Value = row.try_get("bindings")?;
    let bindings: Vec<SchemaPipelineBinding> =
        serde_json::from_value(bindings_val).unwrap_or_default();
    let default_pipelines: Vec<String> = row.try_get("default_pipelines")?;
    let aliases_val: serde_json::Value = row.try_get("aliases")?;
    let aliases: HashMap<String, String> = serde_json::from_value(aliases_val).unwrap_or_default();
    let version: i64 = row.try_get("version")?;
    let schema_yaml: Option<String> = row.try_get("schema_yaml")?;

    Ok(PipelineRoutingBundle {
        pipelines,
        bindings,
        default_pipelines,
        aliases,
        version,
        schema_yaml,
    })
}

/// Publishes schema signatures if the routing bundle still has the expected version.
///
/// # Errors
///
/// Returns [`ApiError::Conflict`] if another routing or classification update was published first.
pub async fn update_schema_classification(
    pool: &PgPool,
    schema_yaml: Option<&str>,
    expected_version: i64,
) -> Result<i64, ApiError> {
    let version = sqlx_core::query_scalar::query_scalar::<Postgres, i64>(
        "UPDATE pipeline_routing_config SET schema_yaml = $1, version = version + 1, updated_at = now() WHERE id = 1 AND version = $2 RETURNING version",
    )
    .bind(schema_yaml)
    .bind(expected_version)
    .fetch_optional(pool)
    .await?;
    let Some(version) = version else {
        return Err(ApiError::Conflict(
            "Classification changed since it was loaded. Reload and retry.".to_owned(),
        ));
    };
    Ok(version)
}

/// Validates and updates schema-to-pipeline bindings, default pipelines, and schema aliases.
///
/// # Errors
///
/// Returns [`ApiError::Unprocessable`] if any referenced pipeline name is unknown or disabled.
pub async fn update_pipeline_routing(
    pool: &PgPool,
    req: UpdatePipelineRoutingRequest,
) -> Result<PipelineRoutingBundle, ApiError> {
    let mut valid_names: HashSet<String> = list_builtin_pipelines()
        .into_iter()
        .map(|b| b.name)
        .collect();
    for p in list_pipelines(pool).await? {
        if p.enabled {
            valid_names.insert(p.name);
        }
    }

    for binding in &req.bindings {
        if binding.schema.trim().is_empty() {
            return Err(ApiError::Unprocessable(
                "schema binding cannot have an empty schema name".to_string(),
                None,
            ));
        }
        for p in &binding.pipelines {
            if !valid_names.contains(p) {
                return Err(ApiError::Unprocessable(
                    format!("unknown or disabled processing pipeline '{p}'"),
                    None,
                ));
            }
        }
    }
    for p in &req.default_pipelines {
        if !valid_names.contains(p) {
            return Err(ApiError::Unprocessable(
                format!("unknown or disabled default pipeline '{p}'"),
                None,
            ));
        }
    }

    query::<Postgres>(
        r#"
        UPDATE pipeline_routing_config
        SET bindings = $1,
            default_pipelines = $2,
            aliases = $3,
            version = version + 1,
            updated_at = now()
        WHERE id = 1
        "#,
    )
    .bind(Json(&req.bindings))
    .bind(&req.default_pipelines)
    .bind(Json(&req.aliases))
    .execute(pool)
    .await?;

    get_pipeline_routing_bundle(pool).await
}
