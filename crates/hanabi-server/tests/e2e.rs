use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use hanabi_agent::cli::{AgentCli, IteratorTypeArg, SourceArg};
use hanabi_agent::{AgentExitReason, run_agent, run_agent_with_ready};
use hanabi_common::config::AgentConfig;
use hanabi_common::crypto::generate_nonce;
use hanabi_common::dto::{
    AgentSummary, ClusterStatus, CoverageResponse, CoverageStatus, CreateEnrollmentTokenRequest,
    CreateEnrollmentTokenResponse, CreateRuleRequest, CreateSinkRequest, DerivedAgentStatus,
    EnrollRequest, PaginatedClustersResponse, RuleBundleResponse, RuleSummary, RuleTestRequest,
    RuleTestResponse, ServerIdentityResponse, SinkSummary, SinkTestResponse, SinkType, SourceType,
    UpdateRuleRequest,
};
use hanabi_server::config::ServerConfig;
use hanabi_server::db::{embedded_migrator, init_db};
use hanabi_server::{build_app, build_state_and_workers};
use reqwest::header::{ETAG, IF_NONE_MATCH};
use serde_json::{Value, json};
use sqlx_core::query::query;
use sqlx_postgres::Postgres;
use tempfile::TempDir;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn make_agent_cli(
    server_url: &str,
    enrollment_token: Option<&str>,
    server_pubkey: Option<&str>,
    state_file: PathBuf,
    agent_id: &str,
    source: SourceArg,
    path: Option<PathBuf>,
) -> AgentCli {
    AgentCli {
        server_url: server_url.to_string(),
        enrollment_token: enrollment_token.map(str::to_string),
        server_pubkey: server_pubkey.map(str::to_string),
        state_file,
        agent_id: Some(agent_id.to_string()),
        source,
        stream: None,
        region: None,
        iterator_type: IteratorTypeArg::Latest,
        checkpoint_file: None,
        listen: "127.0.0.1:0".to_string(),
        path,
        follow: false,
        rate: None,
    }
}

async fn poll_until<F, Fut>(timeout: Duration, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if f().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out after {timeout:?} waiting for condition"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

#[derive(Clone, Debug)]
struct ReceivedEvent {
    event_type: String,
    payload: Value,
}

#[tokio::test]
async fn full_end_to_end_lifecycle_and_detection_pipeline() {
    let Ok(db_url) = std::env::var("HANABI_TEST_DATABASE_URL") else {
        eprintln!("skipping e2e test: HANABI_TEST_DATABASE_URL is not set");
        return;
    };

    let pool = init_db(&db_url).await.expect("connect and migrate");
    embedded_migrator().run(&pool).await.unwrap();

    // Clean state for deterministic test run.
    query::<Postgres>(
        "TRUNCATE server_identity, enrollment_tokens, agent_settings_global, agents, rules, alert_clusters, alerts, sinks, processing_pipelines, pipeline_routing_config, dashboard_sessions, dashboard_users CASCADE",
    )
    .execute(&pool)
    .await
    .unwrap();

    let bootstrap_token = "hanabi_enroll_test_bootstrap";
    let admin_email = format!("hanabi-e2e-{}@example.test", Uuid::new_v4());
    let admin_password = "hanabi-e2e-password-long-enough";
    let server_cfg = ServerConfig {
        database_url: Some(db_url.clone()),
        fallback_database_url: None,
        listen: "127.0.0.1:0".to_string(),
        rules_dir: repo_root().join("rules"),
        server_signing_key: None,
        bootstrap_enrollment_token: Some(bootstrap_token.to_string()),
        web_dist_dir: None,
        stale_sweep_secs: 1,
        admin_email: Some(admin_email.clone()),
        admin_password: Some(admin_password.to_string()),
        admin_display_name: "E2E Admin".to_string(),
        dashboard_secure_cookie: false,
    };

    let server_shutdown = CancellationToken::new();
    let state = build_state_and_workers(pool.clone(), &server_cfg, server_shutdown.clone())
        .await
        .unwrap();
    hanabi_server::dashboard_auth::provision_admin(
        &pool,
        Some(&admin_email),
        Some("a-different-password-that-must-not-replace-the-first"),
        "Different Name",
        &state.dashboard_auth,
    )
    .await
    .unwrap();
    let web_dist = TempDir::new().unwrap();
    std::fs::create_dir_all(web_dist.path().join("assets")).unwrap();
    std::fs::write(
        web_dist.path().join("index.html"),
        "<!doctype html><html><body>Hanabi SPA</body></html>",
    )
    .unwrap();
    std::fs::write(
        web_dist.path().join("assets/app.js"),
        "window.hanabi = true;",
    )
    .unwrap();
    let web_dist_dir = web_dist.path().to_path_buf();
    let app = build_app(state, Some(&web_dist_dir));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr: SocketAddr = listener.local_addr().unwrap();
    let base_url = format!("http://{server_addr}");

    let server_handle = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .default_headers({
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert("x-hanabi-dashboard", "1".parse().unwrap());
            headers
        })
        .build()
        .unwrap();

    let login = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&serde_json::json!({"email": admin_email, "password": admin_password}))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let login_cookie = login.headers()[reqwest::header::SET_COOKIE]
        .to_str()
        .unwrap();
    assert!(login_cookie.contains("HttpOnly; SameSite=Lax"));
    assert!(!login_cookie.contains("; Secure"));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .default_headers({
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert("x-hanabi-dashboard", "1".parse().unwrap());
            headers.insert(
                reqwest::header::COOKIE,
                login_cookie.split(';').next().unwrap().parse().unwrap(),
            );
            headers
        })
        .build()
        .unwrap();
    let session = client
        .get(format!("{base_url}/api/v1/auth/session"))
        .send()
        .await
        .unwrap();
    assert_eq!(session.status(), StatusCode::OK);
    assert_eq!(
        session.headers()[reqwest::header::CACHE_CONTROL],
        "no-store"
    );

    let denied_client = reqwest::Client::new();
    let login_only_client = reqwest::Client::builder()
        .default_headers({
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert("x-hanabi-dashboard", "1".parse().unwrap());
            headers
        })
        .build()
        .unwrap();
    let wrong_password = login_only_client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&serde_json::json!({"email": admin_email, "password": "wrong-password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_password.status(), StatusCode::UNAUTHORIZED);
    let wrong_password_body = wrong_password.text().await.unwrap();
    let unknown_email = login_only_client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&serde_json::json!({"email": "unknown@example.test", "password": "wrong-password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_email.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(unknown_email.text().await.unwrap(), wrong_password_body);
    assert_eq!(
        denied_client
            .get(format!("{base_url}/fleet"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "<!doctype html><html><body>Hanabi SPA</body></html>"
    );
    assert_eq!(
        denied_client
            .get(format!("{base_url}/assets/app.js"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "window.hanabi = true;"
    );
    assert_eq!(
        denied_client
            .get(format!("{base_url}/assets/missing.js"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        denied_client
            .get(format!("{base_url}/api/v1/agents"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        denied_client
            .get(format!("{base_url}/api/v1/unknown-path"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        denied_client
            .post(format!("{base_url}/api/v1/auth/login"))
            .json(&serde_json::json!({"email": admin_email, "password": admin_password}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // ------------------------------------------------------------------------
    // 1. Server Identity & Enrollment Token Security
    // ------------------------------------------------------------------------
    let identity: ServerIdentityResponse = client
        .get(format!("{base_url}/api/v1/server/identity"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!identity.server_pubkey.is_empty());

    // Invalid enrollment token -> 401
    let invalid_enroll = client
        .post(format!("{base_url}/api/v1/agents/enroll"))
        .bearer_auth("hanabi_enroll_bogus")
        .json(&EnrollRequest {
            agent_id: "bad-agent".into(),
            source_type: SourceType::Http,
            binary_version: "0.1.0".into(),
            client_nonce: generate_nonce(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(invalid_enroll.status(), StatusCode::UNAUTHORIZED);

    // Create max_uses=1 token, use it once, verify 2nd use -> 403
    let one_shot: CreateEnrollmentTokenResponse = client
        .post(format!("{base_url}/api/v1/enrollment-tokens"))
        .json(&CreateEnrollmentTokenRequest {
            name: "one-shot".into(),
            max_uses: Some(1),
            expires_in_secs: Some(3600),
            expires_at: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let first_ok = client
        .post(format!("{base_url}/api/v1/agents/enroll"))
        .bearer_auth(&one_shot.token)
        .json(&EnrollRequest {
            agent_id: "one-shot-agent".into(),
            source_type: SourceType::File,
            binary_version: "0.1.0".into(),
            client_nonce: generate_nonce(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(first_ok.status(), StatusCode::OK);

    let second_exhausted = client
        .post(format!("{base_url}/api/v1/agents/enroll"))
        .bearer_auth(&one_shot.token)
        .json(&EnrollRequest {
            agent_id: "one-shot-agent-2".into(),
            source_type: SourceType::File,
            binary_version: "0.1.0".into(),
            client_nonce: generate_nonce(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(second_exhausted.status(), StatusCode::FORBIDDEN);

    // Revoking an enrollment token blocks future enrollments
    let revocable: CreateEnrollmentTokenResponse = client
        .post(format!("{base_url}/api/v1/enrollment-tokens"))
        .json(&CreateEnrollmentTokenRequest {
            name: "revocable".into(),
            max_uses: None,
            expires_in_secs: None,
            expires_at: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let del_tok = client
        .delete(format!(
            "{base_url}/api/v1/enrollment-tokens/{}",
            revocable.id
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(del_tok.status(), StatusCode::NO_CONTENT);
    let rev_enroll = client
        .post(format!("{base_url}/api/v1/agents/enroll"))
        .bearer_auth(&revocable.token)
        .json(&EnrollRequest {
            agent_id: "rev-tok-agent".into(),
            source_type: SourceType::Http,
            binary_version: "0.1.0".into(),
            client_nonce: generate_nonce(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(rev_enroll.status(), StatusCode::FORBIDDEN);

    // Speed up global settings for fast live E2E cycles (sync=5s, hb=5s, flush=200ms).
    let fast_cfg = AgentConfig {
        sync_interval_secs: 5,
        heartbeat_interval_secs: 5,
        batch_size: 100,
        flush_interval_ms: 200,
        buffer_cap: 10000,
        enable_correlation: false,
        sample_tap_enabled: false,
        sample_tap_cap_per_schema: 10,
    };
    let put_res = client
        .put(format!("{base_url}/api/v1/agents/settings"))
        .json(&fast_cfg)
        .send()
        .await
        .unwrap();
    assert_eq!(put_res.status(), StatusCode::OK);

    // ------------------------------------------------------------------------
    // 2. Subscribe to SSE stream & Launch HTTP Agent (Enroll -> Shutdown -> Handshake)
    // ------------------------------------------------------------------------
    let sse_events: Arc<Mutex<Vec<ReceivedEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let sse_events_bg = sse_events.clone();
    let sse_url = format!("{base_url}/api/v1/stream/events");
    let sse_client = reqwest::Client::builder()
        .default_headers({
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert("x-hanabi-dashboard", "1".parse().unwrap());
            headers.insert(
                reqwest::header::COOKIE,
                login_cookie.split(';').next().unwrap().parse().unwrap(),
            );
            headers
        })
        .build()
        .unwrap();
    let sse_task = tokio::spawn(async move {
        let mut resp = sse_client.get(&sse_url).send().await.unwrap();
        let mut buf = String::new();
        while let Ok(Some(chunk)) = resp.chunk().await {
            buf.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(pos) = buf.find("\n\n") {
                let frame = buf[..pos].to_string();
                buf = buf[pos + 2..].to_string();
                let mut ev_type = String::new();
                let mut data = String::new();
                for line in frame.lines() {
                    if let Some(rest) = line.strip_prefix("event:") {
                        ev_type = rest.trim().to_string();
                    } else if let Some(rest) = line.strip_prefix("data:") {
                        if !data.is_empty() {
                            data.push('\n');
                        }
                        data.push_str(rest.trim());
                    }
                }
                if !ev_type.is_empty()
                    && !data.is_empty()
                    && let Ok(val) = serde_json::from_str::<Value>(&data)
                {
                    sse_events_bg.lock().unwrap().push(ReceivedEvent {
                        event_type: ev_type,
                        payload: val,
                    });
                }
            }
        }
    });

    // Give SSE connection a moment to subscribe before starting agent.
    tokio::time::sleep(Duration::from_millis(150)).await;

    let tmp_dir = TempDir::new().unwrap();
    let creds_path = tmp_dir.path().join("agent-creds.json");
    let http_agent_id = "e2e-http-agent";

    let cli1 = make_agent_cli(
        &base_url,
        Some(bootstrap_token),
        Some(&identity.server_pubkey),
        creds_path.clone(),
        http_agent_id,
        SourceArg::Http,
        None,
    );
    let sd1 = CancellationToken::new();
    let (ready_tx1, ready_rx1) = oneshot::channel();
    let sd1_clone = sd1.clone();
    let agent_handle1 =
        tokio::spawn(async move { run_agent_with_ready(cli1, sd1_clone, Some(ready_tx1)).await });
    let _agent_addr1 = ready_rx1.await.unwrap();
    assert!(creds_path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&creds_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Verify agent appears online.
    let agents: Vec<AgentSummary> = client
        .get(format!("{base_url}/api/v1/agents"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a1 = agents.iter().find(|a| a.agent_id == http_agent_id).unwrap();
    assert_eq!(a1.status, DerivedAgentStatus::Online);

    // Graceful shutdown marks agent offline and emits SSE agent_status.
    sd1.cancel();
    assert_eq!(
        agent_handle1.await.unwrap().unwrap(),
        AgentExitReason::GracefulShutdown
    );

    poll_until(Duration::from_secs(5), || {
        let sse = sse_events.clone();
        async move {
            sse.lock().unwrap().iter().any(|e| {
                e.event_type == "agent_status"
                    && e.payload["agent_id"] == http_agent_id
                    && e.payload["status"] == "offline"
            })
        }
    })
    .await;

    // Restart with saved creds ONLY (no enrollment token) -> uses POST /agents/handshake!
    let cli2 = make_agent_cli(
        &base_url,
        None,
        Some(&identity.server_pubkey),
        creds_path.clone(),
        http_agent_id,
        SourceArg::Http,
        None,
    );
    let sd2 = CancellationToken::new();
    let (ready_tx2, ready_rx2) = oneshot::channel();
    let sd2_clone = sd2.clone();
    let agent_handle2 =
        tokio::spawn(async move { run_agent_with_ready(cli2, sd2_clone, Some(ready_tx2)).await });
    let agent_addr = ready_rx2.await.unwrap();
    let agent_base = format!("http://{agent_addr}");

    // ------------------------------------------------------------------------
    // 3. Live Global & Per-Agent Config Push + Override Clear
    // ------------------------------------------------------------------------
    let mut updated_global = fast_cfg.clone();
    updated_global.batch_size = 250;
    client
        .put(format!("{base_url}/api/v1/agents/settings"))
        .json(&updated_global)
        .send()
        .await
        .unwrap();

    poll_until(Duration::from_secs(14), || {
        let c = client.clone();
        let u = format!("{base_url}/api/v1/agents");
        async move {
            let list: Vec<AgentSummary> = c.get(&u).send().await.unwrap().json().await.unwrap();
            let a = list.iter().find(|a| a.agent_id == http_agent_id).unwrap();
            a.acked_config_version == "g3-o0" && a.effective_config.batch_size == 250
        }
    })
    .await;

    // Set per-agent override
    let patched: AgentSummary = client
        .patch(format!("{base_url}/api/v1/agents/{http_agent_id}/config"))
        .json(&json!({ "batch_size": 42, "enable_correlation": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(patched.has_overrides);
    assert_eq!(patched.effective_config.batch_size, 42);
    assert!(patched.effective_config.enable_correlation);

    poll_until(Duration::from_secs(14), || {
        let c = client.clone();
        let u = format!("{base_url}/api/v1/agents");
        async move {
            let list: Vec<AgentSummary> = c.get(&u).send().await.unwrap().json().await.unwrap();
            let a = list.iter().find(|a| a.agent_id == http_agent_id).unwrap();
            a.acked_config_version == "g3-o1"
        }
    })
    .await;

    // Clear overrides with JSON null -> reverts to global (batch_size 250)
    let cleared: AgentSummary = client
        .patch(format!("{base_url}/api/v1/agents/{http_agent_id}/config"))
        .json(&json!({ "batch_size": null, "enable_correlation": null }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!cleared.has_overrides);
    assert_eq!(cleared.effective_config.batch_size, 250);
    assert!(!cleared.effective_config.enable_correlation);

    poll_until(Duration::from_secs(14), || {
        let c = client.clone();
        let u = format!("{base_url}/api/v1/agents");
        async move {
            let list: Vec<AgentSummary> = c.get(&u).send().await.unwrap().json().await.unwrap();
            let a = list.iter().find(|a| a.agent_id == http_agent_id).unwrap();
            a.acked_config_version == "g3-o2"
        }
    })
    .await;

    // ------------------------------------------------------------------------
    // 4. Mock Webhook Sink + Fixture Ingestion (HTTP + OTLP) + Clustering + Dispositions
    // ------------------------------------------------------------------------
    let webhook_hits: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let wh_bg = webhook_hits.clone();
    let wh_app = Router::new()
        .route(
            "/hook",
            post(
                |State(hits): State<Arc<Mutex<Vec<Value>>>>,
                 axum::Json(body): axum::Json<Value>| async move {
                    hits.lock().unwrap().push(body);
                    StatusCode::OK
                },
            ),
        )
        .with_state(wh_bg);
    let wh_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_addr = wh_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(wh_listener, wh_app).await.unwrap();
    });

    let created_sink: SinkSummary = client
        .post(format!("{base_url}/api/v1/sinks"))
        .json(&CreateSinkRequest {
            name: "test-webhook".into(),
            sink_type: SinkType::Webhook,
            endpoint_url: format!("http://{wh_addr}/hook"),
            auth_header: String::new(),
            min_severity: "medium".into(),
            enabled: true,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let test_sink_res: SinkTestResponse = client
        .post(format!("{base_url}/api/v1/sinks/{}/test", created_sink.id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(test_sink_res.success);
    webhook_hits.lock().unwrap().clear();

    // Send fixtures through agent /ingest & /v1/logs (beats-windows sent TWICE to prove clustering).
    let beats_raw =
        std::fs::read_to_string(repo_root().join("fixtures/beats-windows.ndjson")).unwrap();
    let cef_raw = std::fs::read_to_string(repo_root().join("fixtures/cef-firewall.log")).unwrap();
    let syslog_raw =
        std::fs::read_to_string(repo_root().join("fixtures/linux-syslog.log")).unwrap();
    let malformed_raw =
        std::fs::read_to_string(repo_root().join("fixtures/malformed.log")).unwrap();
    let otlp_raw = std::fs::read_to_string(repo_root().join("fixtures/otlp-logs.json")).unwrap();

    for payload in [
        &beats_raw,
        &beats_raw,
        &cef_raw,
        &syslog_raw,
        &malformed_raw,
    ] {
        let r = client
            .post(format!("{agent_base}/ingest"))
            .body(payload.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::ACCEPTED);
    }
    let otlp_res = client
        .post(format!("{agent_base}/v1/logs"))
        .header("content-type", "application/json")
        .body(otlp_raw)
        .send()
        .await
        .unwrap();
    assert_eq!(otlp_res.status(), StatusCode::OK);

    // Wait until all expected clusters are persisted (4 from beats + 1 OTLP + 1 CEF [2 hits] + 2 syslog = 8 clusters).
    poll_until(Duration::from_secs(14), || {
        let c = client.clone();
        let u = format!("{base_url}/api/v1/clusters");
        async move {
            let page: PaginatedClustersResponse =
                c.get(&u).send().await.unwrap().json().await.unwrap();
            page.total >= 8
        }
    })
    .await;

    let clusters_page: PaginatedClustersResponse = client
        .get(format!("{base_url}/api/v1/clusters?limit=100"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Whoami on win-euc-01 was ingested twice -> hit_count == 2 in 15-min cluster!
    let whoami_cluster = clusters_page
        .items
        .iter()
        .find(|c| c.rule_title == "Whoami Process Reconnaissance" && c.entity_key == "win-euc-01")
        .unwrap();
    assert_eq!(whoami_cluster.hit_count, 2);

    // Cluster detail has constituent alerts + matched_fields + raw_event.
    let detail: hanabi_common::dto::ClusterDetailResponse = client
        .get(format!("{base_url}/api/v1/clusters/{}", whoami_cluster.id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(detail.alerts.len(), 2);

    // Disposition update persists.
    let disp_res: hanabi_common::dto::ClusterSummary = client
        .patch(format!(
            "{base_url}/api/v1/clusters/{}/disposition",
            whoami_cluster.id
        ))
        .json(&json!({
            "status": "true_positive",
            "disposition_note": "Confirmed red-team recon"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(disp_res.status, ClusterStatus::TruePositive);
    assert_eq!(disp_res.disposition_note, "Confirmed red-team recon");

    // Verify Webhook fired ONCE per distinct new cluster (8 unique clusters, NOT 13 raw alerts).
    poll_until(Duration::from_secs(5), || {
        let wh = webhook_hits.clone();
        async move { wh.lock().unwrap().len() == 8 }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(webhook_hits.lock().unwrap().len(), 8);

    // SSE received alert_cluster events.
    assert!(
        sse_events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.event_type == "alert_cluster")
    );

    // ------------------------------------------------------------------------
    // 5. Coverage, Rules Lint/Test, ETag 304/200 & File Source Replay
    // ------------------------------------------------------------------------
    // Wait for next heartbeat so agent.schema_counts reflects ecs_windows, cef, syslog.
    poll_until(Duration::from_secs(14), || {
        let c = client.clone();
        let u = format!("{base_url}/api/v1/agents");
        async move {
            let list: Vec<AgentSummary> = c.get(&u).send().await.unwrap().json().await.unwrap();
            let a = list.iter().find(|a| a.agent_id == http_agent_id).unwrap();
            a.schema_counts.contains_key("ecs_windows") && a.schema_counts.contains_key("cef")
        }
    })
    .await;

    // Disable AWS CloudTrail Logging Stopped rule -> verify ETag changes & coverage transitions to disabled_only.
    let all_rules: Vec<RuleSummary> = client
        .get(format!("{base_url}/api/v1/rules"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let stop_log_rule = all_rules
        .iter()
        .find(|r| r.title == "AWS CloudTrail Logging Stopped")
        .unwrap();

    // Check ETag 304 vs 200 using saved agent credential.
    let saved_creds = hanabi_agent::auth::load_credentials(&creds_path).unwrap();
    let rules_resp1 = client
        .get(format!("{base_url}/api/v1/agents/rules"))
        .bearer_auth(&saved_creds.agent_secret)
        .send()
        .await
        .unwrap();
    let etag1 = rules_resp1
        .headers()
        .get(ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let bundle1: RuleBundleResponse = rules_resp1.json().await.unwrap();
    assert_eq!(bundle1.rules.len(), 11);

    let rules_304 = client
        .get(format!("{base_url}/api/v1/agents/rules"))
        .bearer_auth(&saved_creds.agent_secret)
        .header(IF_NONE_MATCH, &etag1)
        .send()
        .await
        .unwrap();
    assert_eq!(rules_304.status(), StatusCode::NOT_MODIFIED);

    // Disable the CloudTrail StopLogging rule.
    client
        .put(format!("{base_url}/api/v1/rules/{}", stop_log_rule.id))
        .json(&UpdateRuleRequest {
            yaml_content: None,
            enabled: Some(false),
            pack_name: None,
        })
        .send()
        .await
        .unwrap();

    let rules_resp2 = client
        .get(format!("{base_url}/api/v1/agents/rules"))
        .bearer_auth(&saved_creds.agent_secret)
        .header(IF_NONE_MATCH, &etag1)
        .send()
        .await
        .unwrap();
    assert_eq!(rules_resp2.status(), StatusCode::OK);
    let bundle2: RuleBundleResponse = rules_resp2.json().await.unwrap();
    assert_eq!(bundle2.rules.len(), 10);

    let cov: CoverageResponse = client
        .get(format!("{base_url}/api/v1/coverage"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tech_status = |id: &str| {
        cov.techniques
            .iter()
            .find(|t| t.technique_id == id)
            .unwrap()
            .status
    };
    assert_eq!(tech_status("T1059.001"), CoverageStatus::ActiveHealthy);
    assert_eq!(tech_status("T1190"), CoverageStatus::ActiveHealthy);
    assert_eq!(tech_status("T1078.004"), CoverageStatus::EnabledNoTelemetry);
    assert_eq!(tech_status("T1562.008"), CoverageStatus::DisabledOnly);

    // Invalid YAML rejected with 422 on POST /api/v1/rules; dry-run tester works.
    let bad_rule_resp = client
        .post(format!("{base_url}/api/v1/rules"))
        .json(&CreateRuleRequest {
            yaml_content: "title: Broken\ndetection:\n  sel:\n    a: b\n  condition: missing\n"
                .into(),
            enabled: Some(true),
            pack_name: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_rule_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let first_beats_line = beats_raw.lines().next().unwrap().to_string();
    let test_out: RuleTestResponse = client
        .post(format!("{base_url}/api/v1/rules/test"))
        .json(&RuleTestRequest {
            yaml_content: None,
            rule_ids: Some(
                all_rules
                    .iter()
                    .filter(|r| r.title == "Suspicious Encoded PowerShell Command")
                    .map(|r| r.id)
                    .collect(),
            ),
            sample_logs: vec![first_beats_line],
            enable_correlation: false,
            include_active_filters: false,
            use_configured_pipelines: true,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(test_out.results[0].matched);
    assert_eq!(test_out.results[0].detected_schema, "ecs_windows");

    // File source replay against CloudTrail fixture.
    let file_creds = tmp_dir.path().join("file-agent-creds.json");
    let file_cli = make_agent_cli(
        &base_url,
        Some(bootstrap_token),
        Some(&identity.server_pubkey),
        file_creds,
        "e2e-file-agent",
        SourceArg::File,
        Some(repo_root().join("fixtures/cloudtrail.ndjson")),
    );
    let file_exit = run_agent(file_cli, CancellationToken::new()).await.unwrap();
    assert_eq!(file_exit, AgentExitReason::GracefulShutdown);

    let ct_clusters: PaginatedClustersResponse = client
        .get(format!(
            "{base_url}/api/v1/clusters?severity=critical&q=ConsoleLogin"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let _ct_all: PaginatedClustersResponse = client
        .get(format!("{base_url}/api/v1/clusters?q=AWS%20Root"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ct_clusters.total == 0); // q searches entity_key/rule_title, not eventName
    assert!(_ct_all.total == 1);

    // ------------------------------------------------------------------------
    // 6. Mid-Flight Revocation, 403 Re-Enroll Block, and Delete -> Re-Enroll
    // ------------------------------------------------------------------------
    let rev_resp = client
        .post(format!("{base_url}/api/v1/agents/{http_agent_id}/revoke"))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), StatusCode::OK);

    // Wait for running HTTP agent to exit with Revoked on its next heartbeat/rule sync (<= 6s).
    let agent_exit2 = tokio::time::timeout(Duration::from_secs(12), agent_handle2)
        .await
        .expect("revoked agent should exit promptly")
        .unwrap()
        .unwrap();
    assert_eq!(agent_exit2, AgentExitReason::Revoked);

    // Re-enrolling a revoked agent_id is blocked with 403 Forbidden.
    let blocked_reenroll = client
        .post(format!("{base_url}/api/v1/agents/enroll"))
        .bearer_auth(bootstrap_token)
        .json(&EnrollRequest {
            agent_id: http_agent_id.into(),
            source_type: SourceType::Http,
            binary_version: "0.1.0".into(),
            client_nonce: generate_nonce(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_reenroll.status(), StatusCode::FORBIDDEN);

    // Deleting the revoked agent record allows re-enrollment.
    let del_agent = client
        .delete(format!("{base_url}/api/v1/agents/{http_agent_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_agent.status(), StatusCode::NO_CONTENT);

    let ok_reenroll = client
        .post(format!("{base_url}/api/v1/agents/enroll"))
        .bearer_auth(bootstrap_token)
        .json(&EnrollRequest {
            agent_id: http_agent_id.into(),
            source_type: SourceType::Http,
            binary_version: "0.1.0".into(),
            client_nonce: generate_nonce(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(ok_reenroll.status(), StatusCode::OK);

    // Confirm SSE observed at least one revoked status too.
    let sse_types: HashSet<String> = sse_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.event_type == "agent_status")
        .filter_map(|e| e.payload["status"].as_str().map(str::to_string))
        .collect();
    assert!(sse_types.contains("offline"));
    assert!(sse_types.contains("revoked"));

    for (agent_id, status, revoked_at, last_heartbeat) in [
        ("delete-online", "healthy", None, "now()"),
        ("delete-degraded", "degraded", None, "now()"),
        (
            "delete-stale",
            "healthy",
            None,
            "now() - interval '5 minutes'",
        ),
        ("delete-offline", "offline", None, "now()"),
        ("delete-revoked", "healthy", Some("now()"), "now()"),
    ] {
        let sql = format!(
            "INSERT INTO agents (agent_id, secret_hash, source_type, reported_status, last_heartbeat_at, revoked_at) VALUES ($1, 'test', 'http', $2, {last_heartbeat}, {})",
            revoked_at.unwrap_or("NULL")
        );
        sqlx_core::query::query::<Postgres>(&sql)
            .bind(agent_id)
            .bind(status)
            .execute(&pool)
            .await
            .unwrap();
        let response = client
            .delete(format!("{base_url}/api/v1/agents/{agent_id}"))
            .send()
            .await
            .unwrap();
        let expected = if status == "offline" || revoked_at.is_some() {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::CONFLICT
        };
        assert_eq!(
            response.status(),
            expected,
            "deletion result for {agent_id}"
        );
    }

    let profile = client
        .patch(format!("{base_url}/api/v1/auth/profile"))
        .json(&serde_json::json!({"display_name": "Hanabi Operator"}))
        .send()
        .await
        .unwrap();
    assert_eq!(profile.status(), StatusCode::OK);
    assert_eq!(
        profile.json::<Value>().await.unwrap()["display_name"],
        "Hanabi Operator"
    );

    let password_change = client
        .put(format!("{base_url}/api/v1/auth/password"))
        .json(&serde_json::json!({
            "current_password": admin_password,
            "new_password": "hanabi-e2e-updated-password-long-enough"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(password_change.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        client
            .get(format!("{base_url}/api/v1/auth/session"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let relogin = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&serde_json::json!({
            "email": admin_email,
            "password": "hanabi-e2e-updated-password-long-enough"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(relogin.status(), StatusCode::OK);
    let relogin_cookie = relogin.headers()[reqwest::header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let session_client = reqwest::Client::builder()
        .default_headers({
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert("x-hanabi-dashboard", "1".parse().unwrap());
            headers.insert(reqwest::header::COOKIE, relogin_cookie.parse().unwrap());
            headers
        })
        .build()
        .unwrap();
    let logout = session_client
        .post(format!("{base_url}/api/v1/auth/logout"))
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    assert!(
        logout.headers()[reqwest::header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    assert_eq!(
        session_client
            .get(format!("{base_url}/api/v1/auth/session"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let _ = sd2;
    sse_task.abort();
    server_shutdown.cancel();
    server_handle.abort();
}
