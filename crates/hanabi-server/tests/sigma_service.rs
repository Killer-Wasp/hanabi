use std::collections::HashMap;

use chrono::Utc;
use hanabi_common::config::{AgentConfig, AgentConfigOverrides};
use hanabi_common::dto::{
    AgentDiscoveredSource, AgentSummary, CoverageStatus, CoverageWeightPreset, DerivedAgentStatus,
    PipelineBundleItem, PipelineRoutingBundle, ReportedStatus, RuleKind, RuleSummary,
    SchemaDriftKind, SchemaPipelineBinding, SourceHealthStatus, SourceType,
};
use hanabi_server::db::alerts::SchemaAlertVolume24h;
use hanabi_server::sigma_service::{
    compute_attack_coverage, compute_attack_coverage_with_options, compute_sources_inventory,
    export_coverage_csv, extract_rule_metadata, generate_suppression_filter_yaml, lint_sigma_yaml,
    test_rules_against_logs, test_rules_against_logs_with_options,
};
use serde_json::json;
use uuid::Uuid;

fn sample_rule(
    title: &str,
    product: Option<&str>,
    category: Option<&str>,
    tags: Vec<&str>,
    enabled: bool,
) -> RuleSummary {
    RuleSummary {
        id: Uuid::new_v4(),
        sigma_id: Uuid::new_v4().to_string(),
        title: title.to_string(),
        description: String::new(),
        level: "high".to_string(),
        logsource_product: product.map(str::to_string),
        logsource_category: category.map(str::to_string),
        logsource_service: None,
        mitre_tags: tags.into_iter().map(str::to_string).collect(),
        rule_kind: RuleKind::Detection,
        filter_target_rules: Vec::new(),
        yaml_content: format!(
            "title: {title}\nlogsource:\n  product: {}\n  category: {}\ndetection:\n  sel:\n    CommandLine|contains: whoami\n  condition: sel\nlevel: high\n",
            product.unwrap_or("windows"),
            category.unwrap_or("process_creation"),
        ),
        enabled,
        pack_name: "test".to_string(),
        version: 1,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

fn sample_agent(status: DerivedAgentStatus, schemas: Vec<(&str, u64)>) -> AgentSummary {
    AgentSummary {
        agent_id: "agent-1".to_string(),
        source_type: SourceType::Http,
        binary_version: "0.1.0".to_string(),
        uptime_secs: 60,
        reported_status: ReportedStatus::Healthy,
        status,
        effective_config: AgentConfig::default(),
        config_overrides: AgentConfigOverrides::default(),
        has_overrides: false,
        config_version: "g1-o0".to_string(),
        acked_config_version: "g1-o0".to_string(),
        eps: 1.0,
        alerts_per_min: 0.1,
        events_total: 100,
        alerts_total: 1,
        dropped_alerts: 0,
        parse_errors: 0,
        format_counts: HashMap::new(),
        schema_counts: schemas
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
        schema_parse_errors: HashMap::new(),
        schema_eps: HashMap::new(),
        schema_fields: HashMap::new(),
        discovered_sources: Vec::new(),
        rule_version: "etag".to_string(),
        last_error: None,
        enrolled_at: Utc::now(),
        revoked_at: None,
        last_heartbeat_at: Utc::now(),
    }
}

#[test]
fn lint_accepts_valid_sigma_and_rejects_invalid_yaml_and_conditions() {
    let valid = r#"
title: Test Rule
id: 11111111-1111-1111-1111-111111111111
description: Detects test execution
author: tester
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains: 'whoami'
  condition: selection
level: medium
tags:
  - attack.discovery
  - attack.t1033
"#;
    let res = lint_sigma_yaml(valid);
    assert!(res.valid, "diagnostics: {:?}", res.diagnostics);

    let invalid_cond = r#"
title: Bad Condition
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains: 'whoami'
  condition: undefined_selection
level: medium
"#;
    let res_bad = lint_sigma_yaml(invalid_cond);
    assert!(!res_bad.valid);
    assert!(res_bad.diagnostics.iter().any(|d| d.severity == "error"));

    let broken_yaml = "title: [unclosed";
    let res_broken = lint_sigma_yaml(broken_yaml);
    assert!(!res_broken.valid);
}

#[test]
fn dry_run_tester_matches_ecs_windows_and_reports_format_and_schema() {
    let yaml = r#"
title: Encoded PowerShell
id: 22222222-2222-2222-2222-222222222222
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains: '-enc'
  condition: selection
level: high
"#;
    let logs = vec![
        r#"{"ecs":{"version":"8.11"},"host":{"name":"ws-01","os":{"type":"windows"}},"process":{"command_line":"powershell.exe -enc AAAA"}}"#.to_string(),
        r#"plain benign line"#.to_string(),
    ];
    let out = test_rules_against_logs(Some(yaml), &[], &logs).unwrap();
    assert_eq!(out.results.len(), 2);
    assert_eq!(out.results[0].detected_format, "json");
    assert_eq!(out.results[0].detected_schema, "ecs_windows");
    assert!(out.results[0].matched);
    assert_eq!(
        out.results[0].matched_rules[0].rule_title,
        "Encoded PowerShell"
    );

    assert_eq!(out.results[1].detected_format, "plain");
    assert!(!out.results[1].matched);
}

#[test]
fn attack_coverage_distinguishes_active_healthy_no_telemetry_and_disabled() {
    let rules = vec![
        sample_rule(
            "Windows Rule",
            Some("windows"),
            Some("process_creation"),
            vec!["attack.execution", "attack.t1059.001"],
            true,
        ),
        sample_rule(
            "AWS Rule",
            Some("aws"),
            Some("cloudtrail"),
            vec!["attack.initial_access", "attack.t1078.004"],
            true,
        ),
        sample_rule(
            "Disabled Linux Rule",
            Some("linux"),
            Some("process_creation"),
            vec!["attack.execution", "attack.t1059.004"],
            false,
        ),
    ];

    // Stale agent telemetry must NOT count as active live telemetry!
    let agents = vec![
        sample_agent(DerivedAgentStatus::Online, vec![("ecs_windows", 42)]),
        sample_agent(DerivedAgentStatus::Stale, vec![("aws_cloudtrail", 99)]),
    ];

    let cov = compute_attack_coverage(&rules, &agents);
    assert_eq!(cov.active_agents, 1);

    let find = |id: &str| {
        cov.techniques
            .iter()
            .find(|t| t.technique_id == id)
            .unwrap()
            .status
    };
    assert_eq!(find("T1059.001"), CoverageStatus::ActiveHealthy);
    assert_eq!(find("T1078.004"), CoverageStatus::EnabledNoTelemetry);
    assert_eq!(find("T1059.004"), CoverageStatus::DisabledOnly);
}

#[test]
fn sigma_filter_lint_metadata_and_suppression_draft_round_trip() {
    let target_rule = sample_rule(
        "Suspicious PowerShell",
        Some("windows"),
        Some("process_creation"),
        vec!["attack.execution", "attack.t1059.001"],
        true,
    );
    let draft_yaml = generate_suppression_filter_yaml(
        &target_rule,
        "ENG-LT019",
        &json!({"CommandLine": "powershell.exe -enc AAAA", "host.name": "ENG-LT019"}),
        Some("Verified IT MDM onboarding script"),
    );

    let lint = lint_sigma_yaml(&draft_yaml);
    assert!(lint.valid, "diagnostics: {:?}", lint.diagnostics);

    let meta = extract_rule_metadata(&draft_yaml).unwrap();
    assert_eq!(meta.rule_kind, RuleKind::Filter);
    assert_eq!(meta.filter_target_rules, vec![target_rule.sigma_id.clone()]);

    let filter_summary = RuleSummary {
        id: Uuid::new_v4(),
        sigma_id: meta.sigma_id,
        title: meta.title,
        description: meta.description,
        level: meta.level,
        logsource_product: meta.logsource_product,
        logsource_category: meta.logsource_category,
        logsource_service: meta.logsource_service,
        mitre_tags: meta.mitre_tags,
        rule_kind: RuleKind::Filter,
        filter_target_rules: meta.filter_target_rules,
        yaml_content: draft_yaml,
        enabled: true,
        pack_name: "suppression".into(),
        version: 1,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };

    let rule_yaml = format!(
        "title: {}\nid: {}\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel:\n    CommandLine|contains: '-enc'\n  condition: sel\nlevel: high\n",
        target_rule.title, target_rule.sigma_id
    );
    let logs = vec![
        r#"{"ecs":{"version":"8.11"},"host":{"name":"ENG-LT019","os":{"type":"windows"}},"process":{"command_line":"powershell.exe -enc AAAA"}}"#.to_string(),
        r#"{"ecs":{"version":"8.11"},"host":{"name":"FIN-WS042","os":{"type":"windows"}},"process":{"command_line":"powershell.exe -enc AAAA"}}"#.to_string(),
    ];

    let out = test_rules_against_logs_with_options(
        Some(&rule_yaml),
        &[],
        &[filter_summary],
        &logs,
        false,
        None,
    )
    .unwrap();
    assert!(!out.results[0].matched);
    assert!(out.results[0].suppressed);
    assert!(out.results[1].matched);
    assert!(!out.results[1].suppressed);
}

#[test]
fn correlation_dry_run_and_custom_pipeline_routing_work() {
    let corr_yaml = r#"
title: SSH Brute Force Burst
id: 44444444-4444-4444-4444-444444444444
logsource:
  product: linux
  service: auth
detection:
  sel:
    keywords|contains: Failed password for
  condition: sel
level: medium
---
title: SSH Brute Force Correlation
id: 55555555-5555-5555-5555-555555555555
correlation:
  type: event_count
  rules:
    - 44444444-4444-4444-4444-444444444444
  group-by:
    - host.name
  timespan: 5m
  condition:
    gte: 2
level: high
"#;
    let logs = vec![
        r#"{"host":{"name":"bastion-1","os":{"type":"linux"}},"service":{"name":"auth"},"keywords":"Failed password for root"}"#.to_string(),
        r#"{"host":{"name":"bastion-1","os":{"type":"linux"}},"service":{"name":"auth"},"keywords":"Failed password for admin"}"#.to_string(),
    ];

    let out =
        test_rules_against_logs_with_options(Some(corr_yaml), &[], &[], &logs, true, None).unwrap();
    assert_eq!(out.results.len(), 2);
    assert!(
        out.results[1]
            .matched_rules
            .iter()
            .any(|m| m.is_correlation && m.correlation_info.is_some())
    );

    let pipe_yaml = r#"
name: custom_srv_pipe
priority: 10
transformations:
  - id: map_cmd
    type: field_name_mapping
    mapping:
      CommandLine: custom.cmd
"#;
    let routing = PipelineRoutingBundle {
        pipelines: vec![PipelineBundleItem {
            id: Uuid::new_v4(),
            name: "custom_srv_pipe".into(),
            description: String::new(),
            yaml_content: pipe_yaml.into(),
            priority: 10,
            version: 1,
        }],
        bindings: vec![SchemaPipelineBinding {
            schema: "vendor_proc".into(),
            pipelines: vec!["custom_srv_pipe".into()],
            logsource_product: Some("windows".into()),
            logsource_category: None,
            logsource_service: None,
        }],
        default_pipelines: Vec::new(),
        aliases: HashMap::from([("generic_json".into(), "vendor_proc".into())]),
        version: 1,
        schema_yaml: None,
    };
    let rule_yaml = r#"
title: Custom Mapped Rule
id: 66666666-6666-6666-6666-666666666666
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|contains: evil
  condition: sel
level: high
"#;
    let pipe_out = test_rules_against_logs_with_options(
        Some(rule_yaml),
        &[],
        &[],
        &[r#"{"custom":{"cmd":"evil.exe"},"host":{"name":"h1"}}"#.to_string()],
        false,
        Some(&routing),
    )
    .unwrap();
    assert!(pipe_out.results[0].matched);
    assert!(pipe_out.results[0].decoded_json.is_object());
}

#[test]
fn expanded_coverage_states_drift_presets_csv_and_sources_inventory() {
    let r_win = sample_rule(
        "Win Whoami",
        Some("windows"),
        Some("process_creation"),
        vec!["attack.execution", "attack.t1059"],
        true,
    );
    let r_linux = sample_rule(
        "Linux Whoami",
        Some("linux"),
        Some("process_creation"),
        vec!["attack.execution", "attack.t1059"],
        true,
    );
    let r_cloud_disabled = sample_rule(
        "Cloud Disabled",
        Some("aws"),
        Some("cloudtrail"),
        vec!["attack.initial_access", "attack.t1078.004"],
        false,
    );

    let mut agent = sample_agent(
        DerivedAgentStatus::Online,
        vec![("ecs_windows", 100), ("aws_cloudtrail", 50)],
    );
    agent.schema_parse_errors.insert("ecs_windows".into(), 5);
    agent.schema_eps.insert("ecs_windows".into(), 12.5);
    agent.schema_eps.insert("aws_cloudtrail".into(), 0.0);
    agent
        .schema_fields
        .insert("ecs_windows".into(), vec!["host.name".into()]);
    agent.discovered_sources = vec![
        AgentDiscoveredSource {
            schema: "ecs_windows".into(),
            format: "json".into(),
            hosts: vec!["FIN-WS01".into()],
            vendor: Some("Elastic".into()),
            product: Some("Winlogbeat".into()),
            events_total: 100,
            parse_errors: 5,
            live_eps: 12.5,
        },
        AgentDiscoveredSource {
            schema: "aws_cloudtrail".into(),
            format: "json".into(),
            hosts: vec!["us-east-1".into()],
            vendor: Some("AWS".into()),
            product: Some("CloudTrail".into()),
            events_total: 50,
            parse_errors: 0,
            live_eps: 0.0,
        },
    ];

    let rules = vec![r_win.clone(), r_linux, r_cloud_disabled];
    let alerts_24h = HashMap::from([(r_win.id, 7)]);
    let cov = compute_attack_coverage_with_options(
        &rules,
        &[agent.clone()],
        &alerts_24h,
        CoverageWeightPreset::EnterpriseWindows,
    );

    let partial = cov
        .techniques
        .iter()
        .find(|t| t.technique_id == "T1059")
        .unwrap();
    assert_eq!(partial.status, CoverageStatus::Partial);
    assert_eq!(partial.alert_count_24h, 7);
    assert!(
        partial
            .drift_warnings
            .iter()
            .any(|w| w.kind == SchemaDriftKind::HighParseErrorRate)
    );
    assert!(
        partial
            .drift_warnings
            .iter()
            .any(|w| w.kind == SchemaDriftKind::MissingRequiredField)
    );

    let data_ready = cov
        .techniques
        .iter()
        .find(|t| t.technique_id == "T1078.004")
        .unwrap();
    assert_eq!(data_ready.status, CoverageStatus::DataReadyNoRule);
    assert!(cov.weighted_coverage_pct > 0.0);
    assert!(cov.overall_parse_health_pct < 100.0);

    let csv = export_coverage_csv(&cov);
    assert!(csv.starts_with("technique_id,tactics,status,"));
    assert!(csv.contains("T1059"));
    assert!(csv.contains("partial"));

    let alert_vols = HashMap::from([(
        "ecs_windows".to_string(),
        SchemaAlertVolume24h {
            detected_format: "json".into(),
            alert_count_24h: 14,
            cluster_count_24h: 3,
            critical_count: 5,
            high_count: 9,
            medium_count: 0,
        },
    )]);
    let inv = compute_sources_inventory(&[agent], &rules, &alert_vols);
    assert_eq!(inv.sources.len(), 2);
    assert_eq!(inv.sources[0].schema, "ecs_windows");
    assert_eq!(inv.sources[0].status, SourceHealthStatus::Degraded);
    assert_eq!(inv.sources[0].active_rules.len(), 1);
    assert_eq!(inv.sources[1].schema, "aws_cloudtrail");
    assert_eq!(inv.sources[1].status, SourceHealthStatus::Silent);
    assert_eq!(inv.top_sources_by_alerts[0].alert_count_24h, 14);
}
