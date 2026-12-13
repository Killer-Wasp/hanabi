/// Agent control-plane HTTP handlers.
pub mod agent_cp;
/// Alert cluster query, disposition, and SSE stream handlers.
pub mod alerts;
pub mod classification;
/// Cookie-based dashboard sign-in and profile handlers.
pub mod auth_routes;
/// Server identity, enrollment token, fleet, settings, sources, samples, and sink handlers.
pub mod management;
/// Custom `rsigma` processing pipeline and routing handlers.
pub mod pipelines;
/// Sigma rule, suppression policy, lint, dry-run test, and ATT&CK coverage handlers.
pub mod rules;

use std::path::PathBuf;

use axum::Router;
use axum::http::{StatusCode, Uri, header};
use axum::response::{Html, IntoResponse};
use axum::routing::{any, delete, get, patch, post, put};
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;

use crate::AppState;

async fn api_not_found() -> axum::response::Response {
    let mut response = StatusCode::NOT_FOUND.into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

/// Builds the Axum [`Router`] for all API endpoints and optional static SPA serving.
pub fn build_router(state: AppState, web_dist_dir: Option<&PathBuf>) -> Router {
    let api = Router::new()
        .route("/api/v1/auth/login", post(auth_routes::login))
        .route("/api/v1/auth/session", get(auth_routes::current))
        .route("/api/v1/auth/logout", post(auth_routes::logout))
        .route("/api/v1/auth/profile", patch(auth_routes::update_profile))
        .route("/api/v1/auth/password", put(auth_routes::update_password))
        .route("/healthz", get(|| async { StatusCode::OK }))
        // Agent Control Plane
        .route("/api/v1/agents/enroll", post(agent_cp::enroll))
        .route("/api/v1/agents/handshake", post(agent_cp::handshake))
        .route("/api/v1/agents/rules", get(agent_cp::get_rules))
        .route("/api/v1/agents/alerts", post(agent_cp::post_alerts))
        .route("/api/v1/agents/heartbeat", post(agent_cp::heartbeat))
        // Management & Fleet
        .route(
            "/api/v1/server/identity",
            get(management::get_server_identity),
        )
        .route(
            "/api/v1/enrollment-tokens",
            get(management::list_tokens).post(management::create_token),
        )
        .route(
            "/api/v1/enrollment-tokens/{id}",
            delete(management::delete_token),
        )
        .route(
            "/api/v1/agents/settings",
            get(management::get_settings).put(management::put_settings),
        )
        .route("/api/v1/agents", get(management::get_agents))
        .route(
            "/api/v1/agents/{agent_id}/config",
            patch(management::patch_config),
        )
        .route(
            "/api/v1/agents/{agent_id}/sample-tap",
            post(management::post_agent_sample_tap),
        )
        .route(
            "/api/v1/agents/{agent_id}/revoke",
            post(management::post_revoke_agent),
        )
        .route(
            "/api/v1/agents/{agent_id}",
            delete(management::remove_agent),
        )
        // Discovered Sources & Live Sample Tap
        .route("/api/v1/sources", get(management::get_sources))
        .route(
            "/api/v1/sources/classification",
            get(classification::get_classification).put(classification::put_classification),
        )
        .route(
            "/api/v1/sources/classification/test",
            post(classification::test_classification),
        )
        .route("/api/v1/samples", get(management::get_samples))
        // Clusters & SSE
        .route("/api/v1/clusters", get(alerts::get_clusters))
        .route("/api/v1/clusters/{id}", get(alerts::get_cluster))
        .route(
            "/api/v1/clusters/{id}/disposition",
            patch(alerts::patch_disposition),
        )
        .route(
            "/api/v1/clusters/{id}/suppression-draft",
            post(alerts::post_suppression_draft),
        )
        .route("/api/v1/stream/events", get(alerts::stream_events))
        // Rules, Suppression Policies, Pipelines & ATT&CK Coverage
        .route(
            "/api/v1/rules",
            get(rules::get_rules).post(rules::post_rule),
        )
        .route(
            "/api/v1/rules/{id}",
            put(rules::put_rule).delete(rules::remove_rule),
        )
        .route("/api/v1/rules/lint", post(rules::lint_rule))
        .route("/api/v1/rules/test", post(rules::test_rules))
        .route(
            "/api/v1/policies",
            get(rules::get_policies).post(rules::post_policy),
        )
        .route("/api/v1/coverage", get(rules::get_coverage))
        .route(
            "/api/v1/pipelines",
            get(pipelines::get_pipelines).post(pipelines::post_pipeline),
        )
        .route(
            "/api/v1/pipelines/validate",
            post(pipelines::validate_pipeline),
        )
        .route(
            "/api/v1/pipelines/routing",
            put(pipelines::put_pipeline_routing),
        )
        .route(
            "/api/v1/pipelines/{id}",
            put(pipelines::put_pipeline).delete(pipelines::remove_pipeline),
        )
        // Outbound Sinks
        .route(
            "/api/v1/sinks",
            get(management::get_sinks).post(management::post_sink),
        )
        .route(
            "/api/v1/sinks/{id}",
            put(management::put_sink).delete(management::remove_sink),
        )
        .route("/api/v1/sinks/{id}/test", post(management::test_sink))
        .layer(TraceLayer::new_for_http())
        .with_state(state.clone());

    let api = crate::dashboard_auth::protect(api, state.clone())
        .route("/api", any(api_not_found))
        .route("/api/{*path}", any(api_not_found));

    if let Some(dir) = web_dist_dir
        && dir.exists()
    {
        let index_path = dir.join("index.html");
        return api
            .route_service("/assets/{*path}", ServeDir::new(dir))
            .fallback(get(move |uri: Uri| {
                let index_path = index_path.clone();
                async move {
                    if uri
                        .path()
                        .rsplit('/')
                        .next()
                        .is_some_and(|part| part.contains('.'))
                    {
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    match tokio::fs::read_to_string(index_path).await {
                        Ok(html) => {
                            let mut response = Html(html).into_response();
                            response.headers_mut().insert(
                                header::CACHE_CONTROL,
                                axum::http::HeaderValue::from_static("no-cache"),
                            );
                            response
                        }
                        Err(_) => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            }));
    }

    api
}
