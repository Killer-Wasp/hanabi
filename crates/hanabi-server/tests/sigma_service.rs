use std::collections::HashMap;

use chrono::Utc;
use hanabi_common::config::{AgentConfig, AgentConfigOverrides};
use hanabi_common::dto::{
    AgentSummary, CoverageStatus, DerivedAgentStatus, ReportedStatus, RuleSummary, SourceType,
};
use hanabi_server::sigma_service::{
    compute_attack_coverage, lint_sigma_yaml, test_rules_against_logs,
};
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
        format_counts: HashMap::new(),
        schema_counts: schemas
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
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
