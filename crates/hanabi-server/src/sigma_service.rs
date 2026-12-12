use std::collections::{BTreeMap, BTreeSet, HashMap};

use hanabi_common::decode::{
    build_hanabi_router, classify_schema, decode_log_line, field_matches_to_json,
};
use hanabi_common::dto::{
    AgentSummary, CoverageResponse, CoverageRuleRef, CoverageStatus, CoverageTactic,
    CoverageTechnique, DerivedAgentStatus, LintDiagnostic, LintResponse, MatchedRuleInfo,
    RuleSummary, RuleTestLogResult, RuleTestResponse,
};
use rsigma_eval::SchemaClassifier;
use rsigma_parser::lint::lint_yaml_str;
use rsigma_parser::{SigmaCollection, parse_sigma_yaml};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::error::ApiError;

#[derive(Debug, Clone)]
pub struct ParsedRuleMetadata {
    pub sigma_id: String,
    pub title: String,
    pub description: String,
    pub level: String,
    pub logsource_product: Option<String>,
    pub logsource_category: Option<String>,
    pub logsource_service: Option<String>,
    pub mitre_tags: Vec<String>,
}

pub fn lint_sigma_yaml(yaml: &str) -> LintResponse {
    let warnings = lint_yaml_str(yaml);
    let mut diagnostics: Vec<LintDiagnostic> = warnings
        .into_iter()
        .map(|w| LintDiagnostic {
            rule: w.rule.to_string(),
            severity: w.severity.to_string(),
            message: w.message,
            path: w.path,
            line: w.span.map(|s| s.start_line + 1),
            column: w.span.map(|s| s.start_col + 1),
        })
        .collect();

    let has_lint_error = diagnostics.iter().any(|d| d.severity == "error");

    match parse_sigma_yaml(yaml) {
        Ok(raw_coll) => {
            if raw_coll.has_errors() && !has_lint_error {
                for err in raw_coll.errors() {
                    diagnostics.push(LintDiagnostic {
                        rule: "parse_error".to_string(),
                        severity: "error".to_string(),
                        message: err.message.clone(),
                        path: "".to_string(),
                        line: err.location.map(|l| l.line),
                        column: err.location.map(|l| l.col),
                    });
                }
            } else if raw_coll.rules.is_empty() && raw_coll.correlations.is_empty() && !has_lint_error {
                diagnostics.push(LintDiagnostic {
                    rule: "empty_document".to_string(),
                    severity: "error".to_string(),
                    message: "YAML does not contain any Sigma detection or correlation rule"
                        .to_string(),
                    path: "".to_string(),
                    line: None,
                    column: None,
                });
            } else if !has_lint_error && !raw_coll.has_errors() {
                let enable_corr = !raw_coll.correlations.is_empty();
                if let Err(err) = build_hanabi_router(&raw_coll, enable_corr) {
                    diagnostics.push(LintDiagnostic {
                        rule: "compile_error".to_string(),
                        severity: "error".to_string(),
                        message: err.to_string(),
                        path: "".to_string(),
                        line: None,
                        column: None,
                    });
                }
            }
        }
        Err(err) => {
            if !has_lint_error {
                diagnostics.push(LintDiagnostic {
                    rule: "parse_error".to_string(),
                    severity: "error".to_string(),
                    message: err.to_string(),
                    path: "".to_string(),
                    line: err.location().map(|l| l.line as u32),
                    column: err.location().map(|l| l.col as u32),
                });
            }
        }
    }

    let valid = !diagnostics.iter().any(|d| d.severity == "error");
    LintResponse { valid, diagnostics }
}

pub fn extract_rule_metadata(yaml: &str) -> Result<ParsedRuleMetadata, Vec<LintDiagnostic>> {
    let lint = lint_sigma_yaml(yaml);
    if !lint.valid {
        return Err(lint.diagnostics);
    }

    let coll = parse_sigma_yaml(yaml).map_err(|e| {
        vec![LintDiagnostic {
            rule: "parse_error".to_string(),
            severity: "error".to_string(),
            message: e.to_string(),
            path: "".to_string(),
            line: e.location().map(|l| l.line as u32),
            column: e.location().map(|l| l.col as u32),
        }]
    })?;

    if let Some(rule) = coll.rules.first() {
        let sigma_id = rule
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let level = rule
            .level
            .map(|l| l.as_str().to_string())
            .unwrap_or_else(|| "medium".to_string());
        let mitre_tags = rule
            .tags
            .iter()
            .filter(|t| t.to_ascii_lowercase().starts_with("attack."))
            .cloned()
            .collect();

        return Ok(ParsedRuleMetadata {
            sigma_id,
            title: rule.title.clone(),
            description: rule.description.clone().unwrap_or_default(),
            level,
            logsource_product: rule.logsource.product.clone(),
            logsource_category: rule.logsource.category.clone(),
            logsource_service: rule.logsource.service.clone(),
            mitre_tags,
        });
    }

    if let Some(corr) = coll.correlations.first() {
        let sigma_id = corr
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let level = corr
            .level
            .map(|l| l.as_str().to_string())
            .unwrap_or_else(|| "medium".to_string());
        let mitre_tags = corr
            .tags
            .iter()
            .filter(|t| t.to_ascii_lowercase().starts_with("attack."))
            .cloned()
            .collect();

        return Ok(ParsedRuleMetadata {
            sigma_id,
            title: corr.title.clone(),
            description: corr.description.clone().unwrap_or_default(),
            level,
            logsource_product: None,
            logsource_category: None,
            logsource_service: None,
            mitre_tags,
        });
    }

    Err(vec![LintDiagnostic {
        rule: "empty_document".to_string(),
        severity: "error".to_string(),
        message: "no rule found in YAML".to_string(),
        path: "".to_string(),
        line: None,
        column: None,
    }])
}

pub fn test_rules_against_logs(
    yaml_content: Option<&str>,
    db_rules: &[RuleSummary],
    sample_logs: &[String],
) -> Result<RuleTestResponse, ApiError> {
    if yaml_content.is_none() && db_rules.is_empty() {
        return Err(ApiError::BadRequest(
            "either yaml_content or rule_ids must be provided".to_string(),
        ));
    }

    let mut combined = SigmaCollection::default();
    let mut sigma_id_to_uuid: HashMap<String, Uuid> = HashMap::new();
    let mut title_to_uuid: HashMap<String, Uuid> = HashMap::new();

    if let Some(yaml) = yaml_content {
        let lint = lint_sigma_yaml(yaml);
        if !lint.valid {
            let details = serde_json::to_value(&lint.diagnostics).ok();
            return Err(ApiError::Unprocessable(
                "invalid Sigma YAML".to_string(),
                details,
            ));
        }
        let coll = parse_sigma_yaml(yaml)
            .map_err(|e| ApiError::Unprocessable(e.to_string(), None))?
            .into_result()
            .map_err(|diags| {
                ApiError::Unprocessable(
                    diags
                        .into_iter()
                        .map(|d| d.to_string())
                        .collect::<Vec<_>>()
                        .join("; "),
                    None,
                )
            })?;
        combined.rules.extend(coll.rules);
        combined.correlations.extend(coll.correlations);
        combined.filters.extend(coll.filters);
    }

    for rule in db_rules {
        let coll = parse_sigma_yaml(&rule.yaml_content)
            .map_err(|e| ApiError::Internal(format!("stored rule {} failed parse: {e}", rule.id)))?;
        sigma_id_to_uuid.insert(rule.sigma_id.clone(), rule.id);
        title_to_uuid.insert(rule.title.clone(), rule.id);
        combined.rules.extend(coll.rules);
        combined.correlations.extend(coll.correlations);
        combined.filters.extend(coll.filters);
    }

    let router = build_hanabi_router(&combined, false)
        .map_err(|e| ApiError::Unprocessable(format!("failed to compile rules: {e}"), None))?;
    let classifier = SchemaClassifier::builtin();

    let mut results = Vec::with_capacity(sample_logs.len());
    for line in sample_logs {
        let Some(decoded) = decode_log_line(line) else {
            results.push(RuleTestLogResult {
                line: line.clone(),
                detected_format: "empty".to_string(),
                detected_schema: "unknown".to_string(),
                matched: false,
                matched_rules: Vec::new(),
                matched_fields: Value::Object(Map::new()),
            });
            continue;
        };

        let detected_schema = classify_schema(&classifier, &decoded);
        let evals = router.detect_batch(&[&decoded.event]);
        let mut matched_rules = Vec::new();
        let mut merged_fields = Map::new();

        for eval in evals.into_iter().flatten() {
            let Some(det) = eval.as_detection() else {
                continue;
            };
            let fields_json = field_matches_to_json(&det.matched_fields);
            if let Value::Object(ref obj) = fields_json {
                for (k, v) in obj {
                    merged_fields.insert(k.clone(), v.clone());
                }
            }
            let rule_id = eval
                .header
                .rule_id
                .as_ref()
                .and_then(|sid| sigma_id_to_uuid.get(sid))
                .copied()
                .or_else(|| title_to_uuid.get(&eval.header.rule_title).copied());

            matched_rules.push(MatchedRuleInfo {
                rule_id,
                sigma_id: eval.header.rule_id,
                rule_title: eval.header.rule_title,
                level: eval
                    .header
                    .level
                    .map(|l| l.as_str().to_string())
                    .unwrap_or_else(|| "medium".to_string()),
                matched_fields: fields_json,
            });
        }

        results.push(RuleTestLogResult {
            line: line.clone(),
            detected_format: decoded.detected_format.to_string(),
            detected_schema,
            matched: !matched_rules.is_empty(),
            matched_rules,
            matched_fields: Value::Object(merged_fields),
        });
    }

    Ok(RuleTestResponse { results })
}

fn expected_schemas_for_rule(rule: &RuleSummary) -> Vec<&'static str> {
    let product = rule
        .logsource_product
        .as_deref()
        .map(str::to_ascii_lowercase);
    let category = rule
        .logsource_category
        .as_deref()
        .map(str::to_ascii_lowercase);

    if matches!(
        category.as_deref(),
        Some("firewall" | "network_connection" | "proxy" | "webserver")
    ) && product.is_none()
    {
        return vec!["cef", "syslog", "ecs", "generic_json"];
    }

    match product.as_deref() {
        Some("windows") => vec!["ecs_windows", "windows_eventlog", "sysmon", "ecs"],
        Some("linux") => vec!["ecs_linux", "syslog", "ecs"],
        Some("macos") => vec!["ecs", "syslog", "osquery_result"],
        Some("aws") => vec!["aws_cloudtrail", "aws_vpcflow"],
        Some("azure") => vec![
            "azure",
            "azure_activitylogs",
            "azure_auditlogs",
            "azure_signinlogs",
        ],
        Some("gcp") => vec!["gcp_audit"],
        _ => vec![],
    }
}

fn parse_mitre_tags(tags: &[String]) -> (Vec<String>, Vec<String>) {
    let mut tactics = Vec::new();
    let mut techniques = Vec::new();

    for tag in tags {
        let lower = tag.trim().to_ascii_lowercase();
        let Some(rest) = lower.strip_prefix("attack.") else {
            continue;
        };
        if is_technique_id(rest) {
            techniques.push(rest.to_ascii_uppercase());
        } else if !rest.starts_with('g')
            && !rest.starts_with('s')
            && !rest.starts_with("cve-")
            && !rest.is_empty()
        {
            tactics.push(rest.to_string());
        }
    }

    (tactics, techniques)
}

fn is_technique_id(s: &str) -> bool {
    let Some(digits) = s.strip_prefix('t') else {
        return false;
    };
    if let Some((base, sub)) = digits.split_once('.') {
        base.len() == 4
            && base.bytes().all(|b| b.is_ascii_digit())
            && !sub.is_empty()
            && sub.bytes().all(|b| b.is_ascii_digit())
    } else {
        digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_digit())
    }
}

pub fn compute_attack_coverage(rules: &[RuleSummary], agents: &[AgentSummary]) -> CoverageResponse {
    let active_agents: Vec<&AgentSummary> = agents
        .iter()
        .filter(|a| {
            matches!(
                a.status,
                DerivedAgentStatus::Online | DerivedAgentStatus::Degraded
            )
        })
        .collect();

    let mut observed_schemas: HashMap<String, u64> = HashMap::new();
    let mut observed_formats: HashMap<String, u64> = HashMap::new();
    for agent in &active_agents {
        for (schema, count) in &agent.schema_counts {
            if *count > 0 {
                *observed_schemas.entry(schema.clone()).or_insert(0) += count;
            }
        }
        for (fmt, count) in &agent.format_counts {
            if *count > 0 {
                *observed_formats.entry(fmt.clone()).or_insert(0) += count;
            }
        }
    }

    struct TechAccum<'a> {
        tactics: BTreeSet<String>,
        rules: Vec<&'a RuleSummary>,
    }

    let mut by_technique: BTreeMap<String, TechAccum<'_>> = BTreeMap::new();

    for rule in rules {
        let (tactics, techniques) = parse_mitre_tags(&rule.mitre_tags);
        for tech in techniques {
            let entry = by_technique.entry(tech).or_insert_with(|| TechAccum {
                tactics: BTreeSet::new(),
                rules: Vec::new(),
            });
            for t in &tactics {
                entry.tactics.insert(t.clone());
            }
            entry.rules.push(rule);
        }
    }

    let mut techniques_out = Vec::with_capacity(by_technique.len());
    let mut by_tactic: BTreeMap<String, Vec<CoverageTechnique>> = BTreeMap::new();

    for (technique_id, accum) in by_technique {
        let enabled_rules: Vec<&&RuleSummary> =
            accum.rules.iter().filter(|r| r.enabled).collect();
        let enabled_rule_count = enabled_rules.len();
        let total_rule_count = accum.rules.len();

        let mut expected_set: BTreeSet<String> = BTreeSet::new();
        let mut observed_matching: BTreeSet<String> = BTreeSet::new();
        let mut any_enabled_has_telemetry = false;

        for rule in &accum.rules {
            let expected = expected_schemas_for_rule(rule);
            for exp in &expected {
                expected_set.insert((*exp).to_string());
            }
            if rule.enabled {
                let rule_has_telemetry = if expected.is_empty() {
                    !observed_schemas.is_empty() || !observed_formats.is_empty()
                } else {
                    expected.iter().any(|exp| {
                        let present = observed_schemas.contains_key(*exp)
                            || observed_formats.contains_key(*exp);
                        if present {
                            observed_matching.insert((*exp).to_string());
                        }
                        present
                    })
                };
                if rule_has_telemetry {
                    any_enabled_has_telemetry = true;
                }
            }
        }

        let status = if enabled_rule_count == 0 {
            CoverageStatus::DisabledOnly
        } else if any_enabled_has_telemetry {
            CoverageStatus::ActiveHealthy
        } else {
            CoverageStatus::EnabledNoTelemetry
        };

        let tactics_vec: Vec<String> = if accum.tactics.is_empty() {
            vec!["uncategorized".to_string()]
        } else {
            accum.tactics.into_iter().collect()
        };

        let tech = CoverageTechnique {
            technique_id,
            tactics: tactics_vec.clone(),
            status,
            enabled_rule_count,
            total_rule_count,
            expected_schemas: expected_set.into_iter().collect(),
            observed_schemas: observed_matching.into_iter().collect(),
            rules: accum
                .rules
                .iter()
                .map(|r| CoverageRuleRef {
                    id: r.id,
                    sigma_id: r.sigma_id.clone(),
                    title: r.title.clone(),
                    level: r.level.clone(),
                    enabled: r.enabled,
                    logsource_product: r.logsource_product.clone(),
                    logsource_category: r.logsource_category.clone(),
                    logsource_service: r.logsource_service.clone(),
                })
                .collect(),
        };

        for tactic in &tactics_vec {
            by_tactic
                .entry(tactic.clone())
                .or_default()
                .push(tech.clone());
        }
        techniques_out.push(tech);
    }

    let tactics_out = by_tactic
        .into_iter()
        .map(|(tactic, techniques)| CoverageTactic { tactic, techniques })
        .collect();

    CoverageResponse {
        active_agents: active_agents.len(),
        observed_schemas,
        tactics: tactics_out,
        techniques: techniques_out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use hanabi_common::config::{AgentConfig, AgentConfigOverrides};
    use hanabi_common::dto::{ReportedStatus, SourceType};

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
        assert_eq!(out.results[0].matched_rules[0].rule_title, "Encoded PowerShell");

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
}
