/// Agent registry, enrollment token, and settings database queries.
pub mod agents;
/// Alert ingestion, 15-minute clustering, and disposition queries.
pub mod alerts;
/// Custom `rsigma` processing pipelines and schema routing queries.
pub mod pipelines;
/// Sigma rule CRUD and active bundle queries.
pub mod rules;
/// Outbound alert sink persistence queries.
pub mod sinks;

use std::borrow::Cow;
use std::path::Path;

use ed25519_dalek::SigningKey;
use hanabi_common::config::AgentConfig;
use hanabi_common::crypto::{
    generate_ed25519_keypair, sha256_hex, signing_key_from_base64, signing_key_from_seed_bytes,
};
use sqlx_core::migrate::{Migration, MigrationType, Migrator};
use sqlx_core::query::query;
use sqlx_core::query_scalar::query_scalar;
use sqlx_core::row::Row;
use sqlx_core::types::Json;
use sqlx_postgres::{PgPool, PgPoolOptions, Postgres};
use uuid::Uuid;
use walkdir::WalkDir;

use crate::config::ServerConfig;
use crate::sigma_service::extract_rule_metadata;

/// Server UUID and Ed25519 keypair used to sign agent enrollment and handshake responses.
#[derive(Clone)]
pub struct ServerIdentity {
    /// Unique identifier of this server instance.
    pub server_id: Uuid,
    /// Base64-encoded Ed25519 verifying key.
    pub server_pubkey: String,
    /// Ed25519 signing key.
    pub signing_key: SigningKey,
}

/// Returns the embedded SQLx migrator containing the server schema migrations.
pub fn embedded_migrator() -> Migrator {
    Migrator {
        migrations: Cow::Owned(vec![
            Migration::new(
                1,
                Cow::Borrowed("initial_schema"),
                MigrationType::Simple,
                Cow::Borrowed(include_str!("../../migrations/0001_initial_schema.sql")),
                false,
            ),
            Migration::new(
                2,
                Cow::Borrowed("p0_features"),
                MigrationType::Simple,
                Cow::Borrowed(include_str!("../../migrations/0002_p0_features.sql")),
                false,
            ),
            Migration::new(
                3,
                Cow::Borrowed("dashboard_auth"),
                MigrationType::Simple,
                Cow::Borrowed(include_str!("../../migrations/0003_dashboard_auth.sql")),
                false,
            ),
            Migration::new(
                4,
                Cow::Borrowed("schema_classification"),
                MigrationType::Simple,
                Cow::Borrowed(include_str!("../../migrations/0004_schema_classification.sql")),
                false,
            ),
        ]),
        ..Migrator::DEFAULT
    }
}

/// Connects to PostgreSQL at `database_url`, runs embedded migrations, and returns the pool.
///
/// # Errors
///
/// Returns an error if connecting to PostgreSQL or applying migrations fails.
pub async fn init_db(database_url: &str) -> anyhow::Result<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(20)
        .connect(database_url)
        .await?;
    embedded_migrator().run(&pool).await?;
    Ok(pool)
}

/// Ensures server identity, global settings, bootstrap token, and starter rules are initialized.
///
/// # Errors
///
/// Returns an error if any database query or starter rule file read fails.
pub async fn bootstrap_server_state(
    pool: &PgPool,
    cfg: &ServerConfig,
) -> anyhow::Result<ServerIdentity> {
    let identity = ensure_server_identity(pool, cfg.server_signing_key.as_deref()).await?;
    ensure_global_settings(pool).await?;
    pipelines::ensure_default_pipeline_routing(pool).await?;

    if let Some(ref raw_token) = cfg.bootstrap_enrollment_token {
        let trimmed = raw_token.trim();
        if !trimmed.is_empty() {
            seed_bootstrap_enrollment_token(pool, trimmed).await?;
        }
    }

    seed_rules_if_empty(pool, &cfg.rules_dir).await?;
    Ok(identity)
}

async fn ensure_server_identity(
    pool: &PgPool,
    override_signing_key_b64: Option<&str>,
) -> anyhow::Result<ServerIdentity> {
    if let Some(b64) = override_signing_key_b64 {
        let signing_key = signing_key_from_base64(b64)?;
        let pubkey = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            signing_key.verifying_key().as_bytes(),
        );
        let seed_bytes = signing_key.to_bytes().to_vec();
        let new_server_id = Uuid::new_v4();

        let row = query::<Postgres>(
            r#"
            INSERT INTO server_identity (id, server_id, ed25519_public_key, ed25519_private_key)
            VALUES (1, $1, $2, $3)
            ON CONFLICT (id) DO UPDATE
            SET ed25519_public_key = EXCLUDED.ed25519_public_key,
                ed25519_private_key = EXCLUDED.ed25519_private_key
            RETURNING server_id
            "#,
        )
        .bind(new_server_id)
        .bind(&pubkey)
        .bind(&seed_bytes)
        .fetch_one(pool)
        .await?;

        let server_id: Uuid = row.try_get("server_id")?;
        return Ok(ServerIdentity {
            server_id,
            server_pubkey: pubkey,
            signing_key,
        });
    }

    if let Some(row) = query::<Postgres>(
        "SELECT server_id, ed25519_public_key, ed25519_private_key FROM server_identity WHERE id = 1",
    )
    .fetch_optional(pool)
    .await?
    {
        let server_id: Uuid = row.try_get("server_id")?;
        let server_pubkey: String = row.try_get("ed25519_public_key")?;
        let priv_bytes: Vec<u8> = row.try_get("ed25519_private_key")?;
        let signing_key = signing_key_from_seed_bytes(&priv_bytes)?;
        return Ok(ServerIdentity {
            server_id,
            server_pubkey,
            signing_key,
        });
    }

    let (signing_key, pubkey) = generate_ed25519_keypair();
    let server_id = Uuid::new_v4();
    let seed_bytes = signing_key.to_bytes().to_vec();

    let row = query::<Postgres>(
        r#"
        INSERT INTO server_identity (id, server_id, ed25519_public_key, ed25519_private_key)
        VALUES (1, $1, $2, $3)
        ON CONFLICT (id) DO UPDATE SET id = 1
        RETURNING server_id, ed25519_public_key, ed25519_private_key
        "#,
    )
    .bind(server_id)
    .bind(&pubkey)
    .bind(&seed_bytes)
    .fetch_one(pool)
    .await?;

    let final_id: Uuid = row.try_get("server_id")?;
    let final_pub: String = row.try_get("ed25519_public_key")?;
    let final_priv: Vec<u8> = row.try_get("ed25519_private_key")?;
    let final_key = signing_key_from_seed_bytes(&final_priv)?;

    Ok(ServerIdentity {
        server_id: final_id,
        server_pubkey: final_pub,
        signing_key: final_key,
    })
}

async fn ensure_global_settings(pool: &PgPool) -> anyhow::Result<()> {
    let default_cfg = AgentConfig::default();
    query::<Postgres>(
        r#"
        INSERT INTO agent_settings_global (id, config, version)
        VALUES (1, $1, 1)
        ON CONFLICT (id) DO NOTHING
        "#,
    )
    .bind(Json(default_cfg))
    .execute(pool)
    .await?;
    Ok(())
}

async fn seed_bootstrap_enrollment_token(pool: &PgPool, raw_token: &str) -> anyhow::Result<()> {
    let token_hash = sha256_hex(raw_token);
    query::<Postgres>(
        r#"
        INSERT INTO enrollment_tokens (name, token_hash, max_uses)
        VALUES ('bootstrap', $1, NULL)
        ON CONFLICT (token_hash) DO NOTHING
        "#,
    )
    .bind(token_hash)
    .execute(pool)
    .await?;
    Ok(())
}

async fn seed_rules_if_empty(pool: &PgPool, rules_dir: &Path) -> anyhow::Result<()> {
    let count: i64 = query_scalar::<Postgres, i64>("SELECT COUNT(*) FROM rules")
        .fetch_one(pool)
        .await?;
    if count > 0 || !rules_dir.exists() {
        return Ok(());
    }

    let mut files: Vec<_> = WalkDir::new(rules_dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter(|e| {
            matches!(
                e.path().extension().and_then(|s| s.to_str()),
                Some("yml" | "yaml")
            )
        })
        .collect();
    files.sort_by(|a, b| a.path().cmp(b.path()));

    let mut seeded = 0usize;
    for entry in files {
        let path = entry.path();
        let pack_name = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("starter")
            .to_string();
        let yaml = std::fs::read_to_string(path)?;
        let meta = match extract_rule_metadata(&yaml) {
            Ok(m) => m,
            Err(diags) => {
                tracing::warn!(
                    "skipping invalid starter rule {}: {:?}",
                    path.display(),
                    diags
                );
                continue;
            }
        };

        query::<Postgres>(
            r#"
            INSERT INTO rules (
                sigma_id, title, description, level,
                logsource_product, logsource_category, logsource_service,
                mitre_tags, rule_kind, filter_target_rules, yaml_content, enabled, pack_name
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, TRUE, $12)
            ON CONFLICT (sigma_id) DO NOTHING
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
        .bind(&yaml)
        .bind(&pack_name)
        .execute(pool)
        .await?;
        seeded += 1;
    }

    tracing::info!(
        "seeded {seeded} starter Sigma rules from {}",
        rules_dir.display()
    );
    Ok(())
}
