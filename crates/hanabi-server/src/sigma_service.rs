use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use hanabi_common::decode::{
    build_hanabi_router_with_pipelines, classify_schema, decode_log_line, field_matches_to_json,
};
use hanabi_common::dto::{
    AgentSummary, CorrelationMatchInfo, CoverageResponse, CoverageRuleRef, CoverageStatus,
    CoverageTactic, CoverageTechnique, CoverageWeightPreset, DerivedAgentStatus,
    DiscoveredSourceSummary, LintDiagnostic, LintResponse, MatchedRuleInfo, PipelineRoutingBundle,
    RuleKind, RuleSummary, RuleTestLogResult, RuleTestResponse, SchemaDriftKind,
    SchemaDriftWarning, SchemaHealthSummary, SourceHealthStatus, SourceRuleRef,
    SourcesInventoryResponse, TopSourceAlertVolume,
};
use rsigma_eval::SchemaClassifier;
use rsigma_parser::lint::lint_yaml_str;
use rsigma_parser::{Detection, FilterRuleTarget, SigmaCollection, parse_sigma_yaml};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::db::alerts::SchemaAlertVolume24h;
use crate::error::ApiError;

/// Extracted metadata fields from a validated Sigma YAML document.
#[derive(Debug, Clone)]
pub struct ParsedRuleMetadata {
    /// Sigma rule UUID or identifier string.
    pub sigma_id: String,
    /// Rule title.
    pub title: String,
    /// Rule description text.
    pub description: String,
    /// Normalized severity level.
    pub level: String,
    /// Optional Sigma `logsource.product`.
    pub logsource_product: Option<String>,
    /// Optional Sigma `logsource.category`.
    pub logsource_category: Option<String>,
    /// Optional Sigma `logsource.service`.
    pub logsource_service: Option<String>,
    /// Extracted `attack.*` MITRE ATT&CK tags.
    pub mitre_tags: Vec<String>,
    /// Classified Sigma document kind (`detection`, `correlation`, or `filter`).
    pub rule_kind: RuleKind,
    /// Target Sigma rule IDs/titles (or `["any"]`) when `rule_kind` is `filter`.
    pub filter_target_rules: Vec<String>,
}

/// Parses, lints, and trial-compiles a Sigma YAML rule, correlation, or filter document.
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
            } else if raw_coll.rules.is_empty()
                && raw_coll.correlations.is_empty()
                && raw_coll.filters.is_empty()
                && !has_lint_error
            {
                diagnostics.push(LintDiagnostic {
                    rule: "empty_document".to_string(),
                    severity: "error".to_string(),
                    message:
                        "YAML does not contain any Sigma detection, correlation, or filter rule"
                            .to_string(),
                    path: "".to_string(),
                    line: None,
                    column: None,
                });
            } else if !has_lint_error && !raw_coll.has_errors() {
                let enable_corr = !raw_coll.correlations.is_empty();
                if let Err(err) = build_hanabi_router_with_pipelines(&raw_coll, enable_corr, None) {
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
                    line: err.location().map(|l| l.line),
                    column: err.location().map(|l| l.col),
                });
            }
        }
    }

    let valid = !diagnostics.iter().any(|d| d.severity == "error");
    LintResponse { valid, diagnostics }
}

/// Validates `yaml` and extracts normalized metadata for database persistence.
///
/// # Errors
///
/// Returns a list of [`LintDiagnostic`] errors if linting, YAML parsing, or rule extraction fails.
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
            line: e.location().map(|l| l.line),
            column: e.location().map(|l| l.col),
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
            rule_kind: RuleKind::Detection,
            filter_target_rules: Vec::new(),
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
            rule_kind: RuleKind::Correlation,
            filter_target_rules: Vec::new(),
        });
    }

    if let Some(filter) = coll.filters.first() {
        let sigma_id = filter
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let level = filter
            .level
            .map(|l| l.as_str().to_string())
            .unwrap_or_else(|| "informational".to_string());
        let mitre_tags = filter
            .tags
            .iter()
            .filter(|t| t.to_ascii_lowercase().starts_with("attack."))
            .cloned()
            .collect();
        let filter_target_rules = match &filter.rules {
            FilterRuleTarget::Any => vec!["any".to_string()],
            FilterRuleTarget::Specific(targets) => targets.clone(),
        };
        let (logsource_product, logsource_category, logsource_service) = match &filter.logsource {
            Some(ls) => (ls.product.clone(), ls.category.clone(), ls.service.clone()),
            None => (None, None, None),
        };

        return Ok(ParsedRuleMetadata {
            sigma_id,
            title: filter.title.clone(),
            description: filter.description.clone().unwrap_or_default(),
            level,
            logsource_product,
            logsource_category,
            logsource_service,
            mitre_tags,
            rule_kind: RuleKind::Filter,
            filter_target_rules,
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

fn yaml_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Generates a scoped Sigma `filter` YAML snippet from a triaged alert cluster and its rule.
pub fn generate_suppression_filter_yaml(
    rule: &RuleSummary,
    entity_key: &str,
    matched_fields: &Value,
    note: Option<&str>,
) -> String {
    let filter_id = Uuid::new_v4();
    let title = format!("Suppress: {} ({})", rule.title, entity_key);
    let description = note
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            format!(
                "Analyst suppression policy generated from triaged cluster on entity '{entity_key}'."
            )
        });

    let mut logsource_lines = Vec::new();
    if let Some(ref p) = rule.logsource_product {
        logsource_lines.push(format!("  product: {p}"));
    }
    if let Some(ref c) = rule.logsource_category {
        logsource_lines.push(format!("  category: {c}"));
    }
    if let Some(ref s) = rule.logsource_service {
        logsource_lines.push(format!("  service: {s}"));
    }
    if logsource_lines.is_empty() {
        logsource_lines.push("  category: generic".to_string());
    }

    let mut sel_lines = Vec::new();
    if let Some(obj) = matched_fields.as_object() {
        for (field, val) in obj.iter().take(4) {
            let scalar = match val {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                Value::Bool(b) => Some(b.to_string()),
                Value::Array(arr) => arr.first().and_then(|v| match v {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    Value::Bool(b) => Some(b.to_string()),
                    _ => None,
                }),
                _ => None,
            };
            if let Some(s) = scalar {
                let clean_field = field.trim();
                if !clean_field.is_empty() && !s.is_empty() {
                    sel_lines.push(format!("    {clean_field}: {}", yaml_single_quote(&s)));
                }
            }
        }
    }
    if sel_lines.is_empty() && !entity_key.trim().is_empty() && entity_key != "unknown" {
        sel_lines.push(format!(
            "    host.name: {}",
            yaml_single_quote(entity_key.trim())
        ));
    }
    if sel_lines.is_empty() {
        sel_lines.push("    event.kind: 'event'".to_string());
    }

    format!(
        "title: {}\nid: {}\nstatus: experimental\ndescription: {}\nlogsource:\n{}\nfilter:\n  rules:\n    - {}\n  selection:\n{}\n  condition: not selection\n",
        yaml_single_quote(&title),
        filter_id,
        yaml_single_quote(&description),
        logsource_lines.join("\n"),
        rule.sigma_id,
        sel_lines.join("\n")
    )
}

/// Dry-run evaluates optional inline Sigma `yaml_content` and `db_rules` against `sample_logs`.
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] if neither YAML nor rule IDs are provided,
/// [`ApiError::Unprocessable`] if the inline YAML is invalid or fails compilation, or
/// [`ApiError::Internal`] if a stored rule fails to parse.
pub fn test_rules_against_logs(
    yaml_content: Option<&str>,
    db_rules: &[RuleSummary],
    sample_logs: &[String],
) -> Result<RuleTestResponse, ApiError> {
    test_rules_against_logs_with_options(yaml_content, db_rules, &[], sample_logs, false, None)
}

/// Dry-run evaluates optional inline YAML, `db_rules`, and optional `filter_rules` with correlation
/// and custom pipeline routing support.
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] if neither YAML nor rule IDs are provided,
/// [`ApiError::Unprocessable`] if YAML or pipeline compilation fails, or [`ApiError::Internal`]
/// if a stored rule fails to parse.
pub fn test_rules_against_logs_with_options(
    yaml_content: Option<&str>,
    db_rules: &[RuleSummary],
    filter_rules: &[RuleSummary],
    sample_logs: &[String],
    enable_correlation: bool,
    routing: Option<&PipelineRoutingBundle>,
) -> Result<RuleTestResponse, ApiError> {
    if yaml_content.is_none() && db_rules.is_empty() {
        return Err(ApiError::BadRequest(
            "either yaml_content or rule_ids must be provided".to_string(),
        ));
    }

    let mut base_coll = SigmaCollection::default();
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
        base_coll.rules.extend(coll.rules);
        base_coll.correlations.extend(coll.correlations);
        base_coll.filters.extend(coll.filters);
    }

    for rule in db_rules {
        let coll = parse_sigma_yaml(&rule.yaml_content).map_err(|e| {
            ApiError::Internal(format!("stored rule {} failed parse: {e}", rule.id))
        })?;
        sigma_id_to_uuid.insert(rule.sigma_id.clone(), rule.id);
        title_to_uuid.insert(rule.title.clone(), rule.id);
        base_coll.rules.extend(coll.rules);
        base_coll.correlations.extend(coll.correlations);
        base_coll.filters.extend(coll.filters);
    }

    let mut filtered_coll = base_coll.clone();
    let mut has_extra_filters = false;
    for filter in filter_rules {
        if let Ok(coll) = parse_sigma_yaml(&filter.yaml_content)
            && !coll.filters.is_empty()
        {
            has_extra_filters = true;
            filtered_coll.filters.extend(coll.filters);
        }
    }

    let run_correlation = enable_correlation || !filtered_coll.correlations.is_empty();
    let mut router =
        build_hanabi_router_with_pipelines(&filtered_coll, run_correlation, routing)
            .map_err(|e| ApiError::Unprocessable(format!("failed to compile rules: {e}"), None))?;

    let mut unfiltered_router = if has_extra_filters {
        Some(
            build_hanabi_router_with_pipelines(&base_coll, run_correlation, routing).map_err(
                |e| ApiError::Unprocessable(format!("failed to compile rules: {e}"), None),
            )?,
        )
    } else {
        None
    };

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
                decoded_json: Value::Null,
                suppressed: false,
            });
            continue;
        };

        let detected_schema = classify_schema(&classifier, &decoded);
        let evals = if run_correlation {
            router.route(&decoded.event).results
        } else {
            router
                .detect_batch(&[&decoded.event])
                .into_iter()
                .flatten()
                .collect()
        };

        let mut matched_rules = Vec::new();
        let mut merged_fields = Map::new();

        for eval in evals {
            let rule_id = eval
                .header
                .rule_id
                .as_ref()
                .and_then(|sid| sigma_id_to_uuid.get(sid))
                .copied()
                .or_else(|| title_to_uuid.get(&eval.header.rule_title).copied());
            let level = eval
                .header
                .level
                .map(|l| l.as_str().to_string())
                .unwrap_or_else(|| "medium".to_string());

            if let Some(det) = eval.as_detection() {
                let fields_json = field_matches_to_json(&det.matched_fields);
                if let Value::Object(ref obj) = fields_json {
                    for (k, v) in obj {
                        merged_fields.insert(k.clone(), v.clone());
                    }
                }
                matched_rules.push(MatchedRuleInfo {
                    rule_id,
                    sigma_id: eval.header.rule_id,
                    rule_title: eval.header.rule_title,
                    level,
                    matched_fields: fields_json,
                    is_correlation: false,
                    correlation_info: None,
                });
            } else if let Some(corr) = eval.as_correlation() {
                let corr_info = CorrelationMatchInfo {
                    correlation_type: corr.correlation_type.as_str().to_string(),
                    group_key: corr.group_key.clone(),
                    aggregated_value: corr.aggregated_value,
                    timespan_secs: corr.timespan_secs,
                };
                let corr_fields = serde_json::json!({
                    "correlation_type": corr_info.correlation_type,
                    "group_key": corr_info.group_key,
                    "aggregated_value": corr_info.aggregated_value,
                    "timespan_secs": corr_info.timespan_secs,
                });
                if let Value::Object(ref obj) = corr_fields {
                    for (k, v) in obj {
                        merged_fields.insert(k.clone(), v.clone());
                    }
                }
                matched_rules.push(MatchedRuleInfo {
                    rule_id,
                    sigma_id: eval.header.rule_id,
                    rule_title: eval.header.rule_title,
                    level,
                    matched_fields: corr_fields,
                    is_correlation: true,
                    correlation_info: Some(corr_info),
                });
            }
        }

        let suppressed = if matched_rules.is_empty()
            && let Some(ref mut raw_router) = unfiltered_router
        {
            let raw_evals = if run_correlation {
                raw_router.route(&decoded.event).results
            } else {
                raw_router
                    .detect_batch(&[&decoded.event])
                    .into_iter()
                    .flatten()
                    .collect()
            };
            !raw_evals.is_empty()
        } else {
            false
        };

        results.push(RuleTestLogResult {
            line: line.clone(),
            detected_format: decoded.detected_format.to_string(),
            detected_schema,
            matched: !matched_rules.is_empty(),
            matched_rules,
            matched_fields: Value::Object(merged_fields),
            decoded_json: decoded.raw_json,
            suppressed,
        });
    }

    Ok(RuleTestResponse { results })
}

fn collect_detection_fields(det: &Detection, out: &mut BTreeSet<String>) {
    match det {
        Detection::AllOf(items) => {
            for item in items {
                if let Some(ref name) = item.field.name {
                    out.insert(name.clone());
                }
            }
        }
        Detection::AnyOf(subs) | Detection::And(subs) => {
            for sub in subs {
                collect_detection_fields(sub, out);
            }
        }
        Detection::ArrayMatch { field, body, .. } => {
            out.insert(field.clone());
            collect_detection_fields(body, out);
        }
        Detection::Conditional { named, .. } => {
            for sub in named.values() {
                collect_detection_fields(sub, out);
            }
        }
        Detection::Keywords(_) => {}
    }
}

/// Extracts normalized detection field names referenced by a Sigma YAML rule.
pub fn extract_required_fields_for_rule(yaml: &str) -> Vec<String> {
    let Ok(coll) = parse_sigma_yaml(yaml) else {
        return Vec::new();
    };
    let mut fields = BTreeSet::new();
    for rule in &coll.rules {
        for det in rule.detection.named.values() {
            collect_detection_fields(det, &mut fields);
        }
    }
    fields.into_iter().collect()
}

fn field_aliases_for_drift(field: &str) -> Vec<String> {
    let mut candidates = vec![field.to_string(), field.to_ascii_lowercase()];
    match field {
        "CommandLine" => candidates.push("process.command_line".to_string()),
        "Image" => candidates.push("process.executable".to_string()),
        "ParentImage" => candidates.push("process.parent.executable".to_string()),
        "ParentCommandLine" => candidates.push("process.parent.command_line".to_string()),
        "User" => candidates.push("user.name".to_string()),
        "SourceIp" => candidates.push("source.ip".to_string()),
        "DestinationIp" => candidates.push("destination.ip".to_string()),
        "Computer" => candidates.push("host.name".to_string()),
        _ => {}
    }
    candidates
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

fn technique_weight(
    preset: CoverageWeightPreset,
    expected_schemas: &[String],
    tactics: &[String],
) -> f64 {
    let has_schema = |prefix: &str| expected_schemas.iter().any(|s| s.starts_with(prefix));
    match preset {
        CoverageWeightPreset::Balanced => 1.0,
        CoverageWeightPreset::EnterpriseWindows => {
            if has_schema("ecs_windows") || has_schema("sysmon") || has_schema("windows") {
                2.0
            } else if tactics
                .iter()
                .any(|t| t == "credential_access" || t == "execution")
            {
                1.5
            } else {
                0.75
            }
        }
        CoverageWeightPreset::CloudAws => {
            if has_schema("aws_") || has_schema("azure") || has_schema("gcp_") {
                2.0
            } else if tactics
                .iter()
                .any(|t| t == "initial_access" || t == "defense_evasion")
            {
                1.4
            } else {
                0.75
            }
        }
        CoverageWeightPreset::LinuxServer => {
            if has_schema("ecs_linux") || has_schema("syslog") {
                2.0
            } else if tactics
                .iter()
                .any(|t| t == "privilege_escalation" || t == "execution")
            {
                1.5
            } else {
                0.75
            }
        }
        CoverageWeightPreset::NetworkEdge => {
            if has_schema("cef") || has_schema("syslog") {
                2.0
            } else if tactics
                .iter()
                .any(|t| t == "initial_access" || t == "command_and_control")
            {
                1.5
            } else {
                0.75
            }
        }
    }
}

/// Computes live MITRE ATT&CK coverage across `rules` and active telemetry from `agents`.
pub fn compute_attack_coverage(rules: &[RuleSummary], agents: &[AgentSummary]) -> CoverageResponse {
    compute_attack_coverage_with_options(
        rules,
        agents,
        &HashMap::new(),
        CoverageWeightPreset::Balanced,
    )
}

/// Computes data-health-aware MITRE ATT&CK coverage with 24h alert counts, drift warnings,
/// and industry weighting presets.
pub fn compute_attack_coverage_with_options(
    rules: &[RuleSummary],
    agents: &[AgentSummary],
    rule_alerts_24h: &HashMap<Uuid, i64>,
    preset: CoverageWeightPreset,
) -> CoverageResponse {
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
    let mut schema_parse_errors: HashMap<String, u64> = HashMap::new();
    let mut schema_eps: HashMap<String, f64> = HashMap::new();
    let mut schema_has_eps: HashSet<String> = HashSet::new();
    let mut schema_agent_ids: HashMap<String, HashSet<String>> = HashMap::new();
    let mut schema_fields: HashMap<String, BTreeSet<String>> = HashMap::new();

    for agent in &active_agents {
        for (schema, count) in &agent.schema_counts {
            if *count > 0 {
                *observed_schemas.entry(schema.clone()).or_insert(0) += count;
                schema_agent_ids
                    .entry(schema.clone())
                    .or_default()
                    .insert(agent.agent_id.clone());
            }
        }
        for (fmt, count) in &agent.format_counts {
            if *count > 0 {
                *observed_formats.entry(fmt.clone()).or_insert(0) += count;
            }
        }
        for (schema, errs) in &agent.schema_parse_errors {
            *schema_parse_errors.entry(schema.clone()).or_insert(0) += errs;
        }
        for (schema, eps) in &agent.schema_eps {
            schema_has_eps.insert(schema.clone());
            *schema_eps.entry(schema.clone()).or_insert(0.0) += eps;
        }
        for (schema, fields) in &agent.schema_fields {
            let entry = schema_fields.entry(schema.clone()).or_default();
            for f in fields {
                entry.insert(f.clone());
            }
        }
    }

    // Build per-schema health and drift warnings.
    let detection_rules: Vec<&RuleSummary> = rules
        .iter()
        .filter(|r| r.rule_kind != RuleKind::Filter)
        .collect();

    let mut all_health_schemas: BTreeSet<String> = observed_schemas.keys().cloned().collect();
    for k in schema_parse_errors.keys() {
        all_health_schemas.insert(k.clone());
    }

    let mut schema_health_map: BTreeMap<String, SchemaHealthSummary> = BTreeMap::new();
    let mut total_events_all = 0u64;
    let mut total_errors_all = 0u64;

    for schema in all_health_schemas {
        let events_total = observed_schemas.get(&schema).copied().unwrap_or(0);
        let parse_errors = schema_parse_errors.get(&schema).copied().unwrap_or(0);
        total_events_all += events_total;
        total_errors_all += parse_errors;
        let parse_success_rate = if events_total > 0 {
            1.0 - (parse_errors.min(events_total) as f64 / events_total as f64)
        } else {
            1.0
        };
        let live_eps = schema_eps.get(&schema).copied().unwrap_or(0.0);
        let agent_count = schema_agent_ids.get(&schema).map_or(0, HashSet::len);
        let fields_vec: Vec<String> = schema_fields
            .get(&schema)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        let fields_lower: HashSet<String> =
            fields_vec.iter().map(|f| f.to_ascii_lowercase()).collect();

        let mut drift_warnings = Vec::new();
        if events_total > 0 && schema_has_eps.contains(&schema) && live_eps == 0.0 {
            let affected: Vec<String> = detection_rules
                .iter()
                .filter(|r| r.enabled && expected_schemas_for_rule(r).contains(&schema.as_str()))
                .map(|r| r.title.clone())
                .collect();
            drift_warnings.push(SchemaDriftWarning {
                kind: SchemaDriftKind::SilentSource,
                schema: schema.clone(),
                message: format!(
                    "Schema '{schema}' reported {events_total} historical events but live EPS is 0.0"
                ),
                affected_rules: affected,
            });
        }
        if events_total > 0 && parse_success_rate < 0.98 {
            let affected: Vec<String> = detection_rules
                .iter()
                .filter(|r| r.enabled && expected_schemas_for_rule(r).contains(&schema.as_str()))
                .map(|r| r.title.clone())
                .collect();
            drift_warnings.push(SchemaDriftWarning {
                kind: SchemaDriftKind::HighParseErrorRate,
                schema: schema.clone(),
                message: format!(
                    "Schema '{schema}' parse success rate is {:.1}% ({parse_errors}/{events_total} errors)",
                    parse_success_rate * 100.0
                ),
                affected_rules: affected,
            });
        }
        if !fields_lower.is_empty() {
            for rule in &detection_rules {
                if !rule.enabled || !expected_schemas_for_rule(rule).contains(&schema.as_str()) {
                    continue;
                }
                let required = extract_required_fields_for_rule(&rule.yaml_content);
                let missing: Vec<String> = required
                    .into_iter()
                    .filter(|req| {
                        !field_aliases_for_drift(req)
                            .iter()
                            .any(|cand| fields_lower.contains(&cand.to_ascii_lowercase()))
                    })
                    .collect();
                if !missing.is_empty() {
                    drift_warnings.push(SchemaDriftWarning {
                        kind: SchemaDriftKind::MissingRequiredField,
                        schema: schema.clone(),
                        message: format!(
                            "Rule '{}' expects field(s) [{}] missing from observed '{schema}' payloads",
                            rule.title,
                            missing.join(", ")
                        ),
                        affected_rules: vec![rule.title.clone()],
                    });
                }
            }
        }

        schema_health_map.insert(
            schema.clone(),
            SchemaHealthSummary {
                schema,
                events_total,
                parse_errors,
                parse_success_rate,
                live_eps,
                active_agents: agent_count,
                observed_fields: fields_vec,
                drift_warnings,
            },
        );
    }

    let overall_parse_health_pct = if total_events_all > 0 {
        ((1.0 - (total_errors_all.min(total_events_all) as f64 / total_events_all as f64)) * 100.0)
            .clamp(0.0, 100.0)
    } else {
        100.0
    };

    struct TechAccum<'a> {
        tactics: BTreeSet<String>,
        rules: Vec<&'a RuleSummary>,
    }

    let mut by_technique: BTreeMap<String, TechAccum<'_>> = BTreeMap::new();

    for rule in &detection_rules {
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
    let mut weighted_score_sum = 0.0f64;
    let mut total_weight_sum = 0.0f64;

    for (technique_id, accum) in by_technique {
        let enabled_rule_count = accum.rules.iter().filter(|r| r.enabled).count();
        let total_rule_count = accum.rules.len();

        let mut expected_set: BTreeSet<String> = BTreeSet::new();
        let mut observed_matching: BTreeSet<String> = BTreeSet::new();
        let mut enabled_with_telemetry = 0usize;
        let mut any_rule_has_telemetry = false;
        let mut alert_count_24h = 0i64;

        for rule in &accum.rules {
            alert_count_24h += rule_alerts_24h.get(&rule.id).copied().unwrap_or(0);
            let expected = expected_schemas_for_rule(rule);
            for exp in &expected {
                expected_set.insert((*exp).to_string());
            }
            let rule_has_telemetry = if expected.is_empty() {
                !observed_schemas.is_empty() || !observed_formats.is_empty()
            } else {
                expected.iter().any(|exp| {
                    let present =
                        observed_schemas.contains_key(*exp) || observed_formats.contains_key(*exp);
                    if present {
                        observed_matching.insert((*exp).to_string());
                    }
                    present
                })
            };
            if rule_has_telemetry {
                any_rule_has_telemetry = true;
                if rule.enabled {
                    enabled_with_telemetry += 1;
                }
            }
        }

        let status = if enabled_rule_count == 0 {
            if any_rule_has_telemetry {
                CoverageStatus::DataReadyNoRule
            } else {
                CoverageStatus::DisabledOnly
            }
        } else if enabled_with_telemetry == enabled_rule_count {
            CoverageStatus::ActiveHealthy
        } else if enabled_with_telemetry > 0 {
            CoverageStatus::Partial
        } else {
            CoverageStatus::EnabledNoTelemetry
        };

        let tactics_vec: Vec<String> = if accum.tactics.is_empty() {
            vec!["uncategorized".to_string()]
        } else {
            accum.tactics.into_iter().collect()
        };
        let expected_vec: Vec<String> = expected_set.into_iter().collect();
        let weight = technique_weight(preset, &expected_vec, &tactics_vec);

        let tech_rule_titles: HashSet<&str> =
            accum.rules.iter().map(|r| r.title.as_str()).collect();
        let mut drift_warnings = Vec::new();
        for exp in &expected_vec {
            if let Some(health) = schema_health_map.get(exp) {
                for w in &health.drift_warnings {
                    if w.affected_rules.is_empty()
                        || w.affected_rules
                            .iter()
                            .any(|t| tech_rule_titles.contains(t.as_str()))
                    {
                        drift_warnings.push(w.clone());
                    }
                }
            }
        }

        total_weight_sum += weight;
        weighted_score_sum += match status {
            CoverageStatus::ActiveHealthy => weight,
            CoverageStatus::Partial => weight * 0.5,
            CoverageStatus::EnabledNoTelemetry
            | CoverageStatus::DataReadyNoRule
            | CoverageStatus::DisabledOnly => 0.0,
        };

        let tech = CoverageTechnique {
            technique_id,
            tactics: tactics_vec.clone(),
            status,
            enabled_rule_count,
            total_rule_count,
            expected_schemas: expected_vec,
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
            alert_count_24h,
            weight,
            drift_warnings,
        };

        for tactic in &tactics_vec {
            by_tactic
                .entry(tactic.clone())
                .or_default()
                .push(tech.clone());
        }
        techniques_out.push(tech);
    }

    let weighted_coverage_pct = if total_weight_sum > 0.0 {
        ((weighted_score_sum / total_weight_sum) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };

    let tactics_out = by_tactic
        .into_iter()
        .map(|(tactic, techniques)| CoverageTactic { tactic, techniques })
        .collect();

    CoverageResponse {
        active_agents: active_agents.len(),
        observed_schemas,
        tactics: tactics_out,
        techniques: techniques_out,
        schema_health: schema_health_map.into_values().collect(),
        weighted_coverage_pct,
        weight_preset: preset.as_str().to_string(),
        overall_parse_health_pct,
    }
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

/// Renders an ATT&CK [`CoverageResponse`] into an RFC 4180 CSV report.
pub fn export_coverage_csv(coverage: &CoverageResponse) -> String {
    let mut out = String::from(
        "technique_id,tactics,status,weight,enabled_rules,total_rules,alert_count_24h,expected_schemas,observed_schemas,drift_warnings\n",
    );
    for tech in &coverage.techniques {
        let status_str = serde_json::to_string(&tech.status)
            .unwrap_or_else(|_| "\"unknown\"".to_string())
            .trim_matches('"')
            .to_string();
        let row = [
            csv_escape(&tech.technique_id),
            csv_escape(&tech.tactics.join(";")),
            csv_escape(&status_str),
            format!("{:.2}", tech.weight),
            tech.enabled_rule_count.to_string(),
            tech.total_rule_count.to_string(),
            tech.alert_count_24h.to_string(),
            csv_escape(&tech.expected_schemas.join(";")),
            csv_escape(&tech.observed_schemas.join(";")),
            csv_escape(
                &tech
                    .drift_warnings
                    .iter()
                    .map(|w| w.message.as_str())
                    .collect::<Vec<_>>()
                    .join(" | "),
            ),
        ]
        .join(",");
        out.push_str(&row);
        out.push('\n');
    }
    out
}

/// Aggregates discovered telemetry sources, parser health, active rules, and 24h alert volume.
pub fn compute_sources_inventory(
    agents: &[AgentSummary],
    rules: &[RuleSummary],
    alert_vol_24h: &HashMap<String, SchemaAlertVolume24h>,
) -> SourcesInventoryResponse {
    #[derive(Default)]
    struct AggSource {
        source_types: BTreeSet<String>,
        agent_ids: BTreeSet<String>,
        hosts: BTreeSet<String>,
        vendor: Option<String>,
        product: Option<String>,
        events_total: u64,
        parse_errors: u64,
        live_eps: f64,
        has_active_agent: bool,
        has_degraded_agent: bool,
    }

    let coverage = compute_attack_coverage(rules, agents);
    let schema_warnings: HashMap<String, Vec<SchemaDriftWarning>> = coverage
        .schema_health
        .into_iter()
        .map(|h| (h.schema, h.drift_warnings))
        .collect();

    let mut by_key: BTreeMap<(String, String), AggSource> = BTreeMap::new();

    for agent in agents {
        let is_active = matches!(
            agent.status,
            DerivedAgentStatus::Online | DerivedAgentStatus::Degraded
        );
        let is_degraded = agent.status == DerivedAgentStatus::Degraded;

        if !agent.discovered_sources.is_empty() {
            for src in &agent.discovered_sources {
                let entry = by_key
                    .entry((src.schema.clone(), src.format.clone()))
                    .or_default();
                entry
                    .source_types
                    .insert(agent.source_type.as_str().to_string());
                entry.agent_ids.insert(agent.agent_id.clone());
                for h in &src.hosts {
                    entry.hosts.insert(h.clone());
                }
                if entry.vendor.is_none() {
                    entry.vendor = src.vendor.clone();
                }
                if entry.product.is_none() {
                    entry.product = src.product.clone();
                }
                entry.events_total += src.events_total;
                entry.parse_errors += src.parse_errors;
                if is_active {
                    entry.has_active_agent = true;
                    entry.live_eps += src.live_eps;
                }
                if is_degraded {
                    entry.has_degraded_agent = true;
                }
            }
        } else {
            // Legacy fallback when an agent only populated schema_counts / format_counts.
            let dominant_fmt = agent
                .format_counts
                .iter()
                .max_by_key(|(_, c)| *c)
                .map(|(f, _)| f.clone())
                .unwrap_or_else(|| "json".to_string());
            for (schema, &count) in &agent.schema_counts {
                let fmt = if schema == "cef" || schema == "syslog" {
                    schema.clone()
                } else {
                    dominant_fmt.clone()
                };
                let entry = by_key.entry((schema.clone(), fmt)).or_default();
                entry
                    .source_types
                    .insert(agent.source_type.as_str().to_string());
                entry.agent_ids.insert(agent.agent_id.clone());
                entry.events_total += count;
                entry.parse_errors += agent.schema_parse_errors.get(schema).copied().unwrap_or(0);
                if is_active {
                    entry.has_active_agent = true;
                    entry.live_eps += agent.schema_eps.get(schema).copied().unwrap_or(0.0);
                }
                if is_degraded {
                    entry.has_degraded_agent = true;
                }
            }
        }
    }

    let enabled_rules: Vec<&RuleSummary> = rules
        .iter()
        .filter(|r| r.enabled && r.rule_kind != RuleKind::Filter)
        .collect();

    let mut total_events = 0u64;
    let mut total_errors = 0u64;
    let mut total_live_eps = 0.0f64;
    let mut sources = Vec::with_capacity(by_key.len());

    for ((schema, format), agg) in by_key {
        total_events += agg.events_total;
        total_errors += agg.parse_errors;
        total_live_eps += agg.live_eps;

        let parse_success_rate = if agg.events_total > 0 {
            ((1.0 - (agg.parse_errors.min(agg.events_total) as f64 / agg.events_total as f64))
                * 100.0)
                .clamp(0.0, 100.0)
        } else {
            100.0
        };

        let warnings = schema_warnings.get(&schema).cloned().unwrap_or_default();
        let status = if !agg.has_active_agent || (agg.events_total > 0 && agg.live_eps == 0.0) {
            SourceHealthStatus::Silent
        } else if agg.has_degraded_agent || parse_success_rate < 98.0 || !warnings.is_empty() {
            SourceHealthStatus::Degraded
        } else {
            SourceHealthStatus::Healthy
        };

        let active_rules: Vec<SourceRuleRef> = enabled_rules
            .iter()
            .filter(|r| {
                let exp = expected_schemas_for_rule(r);
                exp.is_empty() || exp.contains(&schema.as_str()) || exp.contains(&format.as_str())
            })
            .map(|r| SourceRuleRef {
                id: r.id,
                sigma_id: r.sigma_id.clone(),
                title: r.title.clone(),
                level: r.level.clone(),
                pack_name: r.pack_name.clone(),
            })
            .collect();

        let vol = alert_vol_24h.get(&schema).cloned().unwrap_or_default();
        let source_types = agg
            .source_types
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();

        sources.push(DiscoveredSourceSummary {
            schema,
            format,
            source_types,
            agent_ids: agg.agent_ids.into_iter().collect(),
            hosts: agg.hosts.into_iter().collect(),
            vendor: agg.vendor,
            product: agg.product,
            events_total: agg.events_total,
            parse_errors: agg.parse_errors,
            parse_success_rate,
            live_eps: agg.live_eps,
            status,
            alert_count_24h: vol.alert_count_24h,
            cluster_count_24h: vol.cluster_count_24h,
            active_rules,
            drift_warnings: warnings,
        });
    }

    sources.sort_by(|a, b| {
        b.live_eps
            .partial_cmp(&a.live_eps)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.events_total.cmp(&a.events_total))
    });

    let mut top_sources_by_alerts: Vec<TopSourceAlertVolume> = alert_vol_24h
        .iter()
        .map(|(schema, vol)| TopSourceAlertVolume {
            schema: schema.clone(),
            format: vol.detected_format.clone(),
            alert_count_24h: vol.alert_count_24h,
            cluster_count_24h: vol.cluster_count_24h,
            critical_count: vol.critical_count,
            high_count: vol.high_count,
            medium_count: vol.medium_count,
        })
        .collect();
    top_sources_by_alerts.sort_by_key(|a| std::cmp::Reverse(a.alert_count_24h));
    top_sources_by_alerts.truncate(10);

    let overall_parse_health_pct = if total_events > 0 {
        ((1.0 - (total_errors.min(total_events) as f64 / total_events as f64)) * 100.0)
            .clamp(0.0, 100.0)
    } else {
        100.0
    };

    SourcesInventoryResponse {
        sources,
        top_sources_by_alerts,
        total_live_eps,
        overall_parse_health_pct,
    }
}
