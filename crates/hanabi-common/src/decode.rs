use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use rsigma_eval::schema::SchemaLogsource;
use rsigma_eval::{
    CorrelationConfig, EvalError, Event, FieldMatch, LogSourceExtractor, MatchDetailLevel,
    OnUnknown, Pipeline, RoutingConfig, RoutingPlan, SchemaBinding, SchemaClassifier, SchemaRouter,
    builtin_pipeline_names, builtin_yaml, parse_pipeline, resolve_builtin_pipeline,
};
use rsigma_parser::SigmaCollection;
use rsigma_runtime::input::{
    EventInputDecoded, SyslogConfig, parse_cef, parse_json, parse_logfmt, parse_plain, parse_syslog,
};
use serde_json::{Map, Value, json};

use crate::classification::schema_classifier;
use crate::dto::{BuiltinPipelineInfo, PipelineRoutingBundle, SchemaPipelineBinding};

/// Decoded log event paired with format detection metadata.
pub struct DecodedLog {
    /// Decoded `rsigma` event ready for rule evaluation.
    pub event: EventInputDecoded,
    /// Detected input format (`"cef"`, `"json"`, `"syslog"`, `"logfmt"`, or `"plain"`).
    pub detected_format: &'static str,
    /// JSON representation of the decoded event.
    pub raw_json: Value,
    /// `true` when input looked like JSON but failed to parse cleanly.
    pub had_parse_error: bool,
}

/// Decodes a single log line across CEF, JSON, Syslog, logfmt, and plain-text formats.
///
/// Returns `None` when `line` contains only whitespace.
pub fn decode_log_line(line: &str) -> Option<DecodedLog> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. CEF (raw or syslog-prefixed)
    if let Some(cef_slice) = extract_cef_slice(trimmed)
        && let Some(event) = parse_cef(cef_slice)
    {
        let raw_json = event.to_json();
        return Some(DecodedLog {
            event,
            detected_format: "cef",
            raw_json,
            had_parse_error: false,
        });
    }

    // 2. JSON object
    if trimmed.starts_with('{') {
        if let Some(event) = parse_json(trimmed) {
            let raw_json = event.to_json();
            return Some(DecodedLog {
                event,
                detected_format: "json",
                raw_json,
                had_parse_error: false,
            });
        }
        // Malformed JSON falls back to plain-text evaluation while flagging parse_error.
        let event = parse_plain(trimmed);
        return Some(DecodedLog {
            event,
            detected_format: "plain",
            raw_json: json!({ "raw": line }),
            had_parse_error: true,
        });
    }

    // 3. Syslog (RFC 3164 / 5424)
    if trimmed.starts_with('<') {
        let event = parse_syslog(trimmed, &SyslogConfig::default());
        match &event {
            EventInputDecoded::Json(_) => {
                let raw_json = event.to_json();
                return Some(DecodedLog {
                    event,
                    detected_format: "json",
                    raw_json,
                    had_parse_error: false,
                });
            }
            EventInputDecoded::Syslog(s) if s.fields().iter().any(|(k, _)| k != "_raw") => {
                let raw_json = event.to_json();
                return Some(DecodedLog {
                    event,
                    detected_format: "syslog",
                    raw_json,
                    had_parse_error: false,
                });
            }
            _ => {}
        }
    }

    // 4. logfmt
    if looks_like_logfmt(trimmed) {
        let event = parse_logfmt(trimmed);
        let raw_json = event.to_json();
        return Some(DecodedLog {
            event,
            detected_format: "logfmt",
            raw_json,
            had_parse_error: false,
        });
    }

    // 5. Plain text fallback
    let event = parse_plain(trimmed);
    Some(DecodedLog {
        event,
        detected_format: "plain",
        raw_json: json!({ "raw": line }),
        had_parse_error: false,
    })
}

fn extract_cef_slice(trimmed: &str) -> Option<&str> {
    if trimmed.starts_with("CEF:") {
        return Some(trimmed);
    }
    if let Some(idx) = trimmed.find("CEF:")
        && trimmed[..idx].ends_with(' ')
    {
        return Some(&trimmed[idx..]);
    }
    None
}

fn looks_like_logfmt(line: &str) -> bool {
    if line.starts_with('{') || line.starts_with('[') || line.starts_with('<') {
        return false;
    }
    let mut kv_count = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;

    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' && in_quotes {
            escaped = true;
            continue;
        }
        if b == b'"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && b.is_ascii_whitespace() {
            let token = &line[start..i];
            if is_valid_kv_token(token) {
                kv_count += 1;
            }
            start = i + 1;
        }
    }
    if start < line.len() && is_valid_kv_token(&line[start..]) {
        kv_count += 1;
    }

    kv_count >= 2
}

fn is_valid_kv_token(token: &str) -> bool {
    let Some((key, val)) = token.split_once('=') else {
        return false;
    };
    !key.is_empty()
        && !val.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Classifies `decoded` against `classifier` and returns its schema label.
pub fn classify_schema(classifier: &SchemaClassifier, decoded: &DecodedLog) -> String {
    if let Some(m) = classifier.classify(&decoded.event) {
        if decoded.detected_format == "syslog" && m.name == "generic_json" {
            return "syslog".to_string();
        }
        return m.name;
    }
    if decoded.detected_format == "syslog" {
        return "syslog".to_string();
    }
    "unknown".to_string()
}

/// Returns the default Hanabi schema-to-pipeline routing configuration (`ecs_windows`, `ecs_linux`, `sysmon`).
pub fn default_hanabi_routing_bundle() -> PipelineRoutingBundle {
    PipelineRoutingBundle {
        pipelines: Vec::new(),
        bindings: vec![
            SchemaPipelineBinding {
                schema: "ecs_windows".to_string(),
                pipelines: vec!["ecs_windows".to_string()],
                logsource_product: None,
                logsource_category: None,
                logsource_service: None,
            },
            SchemaPipelineBinding {
                schema: "ecs_linux".to_string(),
                pipelines: vec!["ecs_linux".to_string()],
                logsource_product: None,
                logsource_category: None,
                logsource_service: None,
            },
            SchemaPipelineBinding {
                schema: "sysmon".to_string(),
                pipelines: vec!["sysmon".to_string()],
                logsource_product: None,
                logsource_category: None,
                logsource_service: None,
            },
        ],
        default_pipelines: Vec::new(),
        aliases: HashMap::new(),
        version: 1,
        schema_yaml: None,
    }
}

/// Validates a custom `rsigma` processing pipeline YAML document, returning its parsed `name` and priority.
///
/// # Errors
///
/// Returns an error description string if `yaml` cannot be parsed as a valid `rsigma` pipeline
/// or has an empty `name`.
pub fn validate_pipeline_yaml(yaml: &str) -> Result<(String, i32), String> {
    let parsed = parse_pipeline(yaml).map_err(|e| e.to_string())?;
    let name = parsed.name.trim().to_string();
    if name.is_empty() {
        return Err("pipeline YAML must specify a non-empty 'name'".to_string());
    }
    Ok((name, parsed.priority as i32))
}

/// Lists all built-in `rsigma` processing pipelines together with their YAML definitions.
pub fn list_builtin_pipelines() -> Vec<BuiltinPipelineInfo> {
    builtin_pipeline_names()
        .iter()
        .filter_map(|&name| {
            builtin_yaml(name).map(|yaml| BuiltinPipelineInfo {
                name: name.to_string(),
                yaml_content: yaml.to_string(),
            })
        })
        .collect()
}

/// Compiles a [`SigmaCollection`] into an `rsigma` [`SchemaRouter`] with built-in Hanabi pipelines.
///
/// # Errors
///
/// Returns [`EvalError`] if resolving built-in pipelines or building the [`SchemaRouter`] fails.
pub fn build_hanabi_router(
    collection: &SigmaCollection,
    enable_correlation: bool,
) -> Result<SchemaRouter, EvalError> {
    build_hanabi_router_with_pipelines(collection, enable_correlation, None)
}

/// Compiles a [`SigmaCollection`] into an `rsigma` [`SchemaRouter`] using an optional server-managed
/// [`PipelineRoutingBundle`].
///
/// # Errors
///
/// Returns [`EvalError`] if parsing custom pipelines, resolving pipeline names, or building the
/// [`SchemaRouter`] fails.
pub fn build_hanabi_router_with_pipelines(
    collection: &SigmaCollection,
    enable_correlation: bool,
    routing: Option<&PipelineRoutingBundle>,
) -> Result<SchemaRouter, EvalError> {
    build_hanabi_router_and_classifier(collection, enable_correlation, routing)
        .map(|(router, _)| router)
}

/// Compiles a Hanabi router and its matching event classifier from a routing bundle.
///
/// # Errors
///
/// Returns [`EvalError`] if schema signatures or processing pipelines cannot be compiled.
pub fn build_hanabi_router_and_classifier(
    collection: &SigmaCollection,
    enable_correlation: bool,
    routing: Option<&PipelineRoutingBundle>,
) -> Result<(SchemaRouter, SchemaClassifier), EvalError> {
    let mut coll = collection.clone();
    if !enable_correlation {
        coll.correlations.clear();
    }

    let default_bundle;
    let effective = match routing {
        Some(r) => r,
        None => {
            default_bundle = default_hanabi_routing_bundle();
            &default_bundle
        }
    };

    let mut custom_map: HashMap<String, Pipeline> =
        HashMap::with_capacity(effective.pipelines.len());
    for item in &effective.pipelines {
        let parsed = parse_pipeline(&item.yaml_content)?;
        custom_map.insert(item.name.clone(), parsed);
    }

    let bindings = effective
        .bindings
        .iter()
        .map(|b| {
            let logsource = if b.logsource_product.is_some()
                || b.logsource_category.is_some()
                || b.logsource_service.is_some()
            {
                Some(SchemaLogsource {
                    product: b.logsource_product.clone(),
                    service: b.logsource_service.clone(),
                    category: b.logsource_category.clone(),
                    custom: HashMap::new(),
                })
            } else {
                None
            };
            SchemaBinding {
                schema: b.schema.clone(),
                pipelines: b.pipelines.clone(),
                logsource,
            }
        })
        .collect();

    let routing_cfg = RoutingConfig {
        on_unknown: OnUnknown::Passthrough,
        bindings,
        default_pipelines: effective.default_pipelines.clone(),
        aliases: effective.aliases.clone(),
    };

    let plan = RoutingPlan::from_config(&routing_cfg);
    let mut pipeline_sets: Vec<Vec<Pipeline>> = Vec::with_capacity(plan.pipeline_sets().len());
    for set in plan.pipeline_sets() {
        let mut resolved = Vec::with_capacity(set.len());
        for name in set {
            if let Some(custom) = custom_map.get(name) {
                resolved.push(custom.clone());
            } else if let Some(res) = resolve_builtin_pipeline(name) {
                resolved.push(res?);
            } else {
                return Err(EvalError::Pipeline(format!(
                    "unknown processing pipeline '{name}'"
                )));
            }
        }
        pipeline_sets.push(resolved);
    }

    let classifier = schema_classifier(effective.schema_yaml.as_deref())
        .map_err(|e| EvalError::Pipeline(format!("invalid schema classification YAML: {e}")))?;
    let router = SchemaRouter::build(
        &coll,
        classifier.clone(),
        plan,
        pipeline_sets,
        CorrelationConfig::default(),
        false,
        MatchDetailLevel::Summary,
        Some(LogSourceExtractor::new()),
        false,
    )?;
    Ok((router, classifier))
}

fn lookup_json_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    if let Some(obj) = root.as_object()
        && let Some(direct) = obj.get(path)
    {
        return Some(direct);
    }
    let mut cur = root;
    for part in path.split('.') {
        cur = cur.as_object()?.get(part)?;
    }
    Some(cur)
}

fn value_as_nonempty_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Extracts the primary entity clustering key from `raw_event` using Hanabi precedence rules.
pub fn extract_entity_key(raw_event: &Value) -> String {
    const PRECEDENCE: [&str; 6] = [
        "host.name",
        "agent.hostname",
        "Computer",
        "winlog.computer_name",
        "user.name",
        "source.ip",
    ];

    for field in PRECEDENCE {
        if let Some(val) = lookup_json_path(raw_event, field)
            && let Some(s) = value_as_nonempty_string(val)
        {
            return s;
        }
    }
    "unknown".to_string()
}

/// Extracts the event UTC timestamp from common timestamp fields, defaulting to `Utc::now()`.
pub fn extract_event_timestamp(raw_event: &Value) -> DateTime<Utc> {
    const TS_FIELDS: [&str; 5] = ["@timestamp", "timestamp", "eventTime", "UtcTime", "time"];

    for field in TS_FIELDS {
        let Some(val) = lookup_json_path(raw_event, field) else {
            continue;
        };
        if let Some(s) = val.as_str() {
            if let Ok(dt) = DateTime::parse_from_rfc3339(s.trim()) {
                return dt.with_timezone(&Utc);
            }
            if let Ok(epoch) = s.trim().parse::<i64>()
                && let Some(dt) = epoch_to_utc(epoch)
            {
                return dt;
            }
        } else if let Some(epoch) = val.as_i64()
            && let Some(dt) = epoch_to_utc(epoch)
        {
            return dt;
        }
    }

    Utc::now()
}

fn epoch_to_utc(val: i64) -> Option<DateTime<Utc>> {
    if val > 1_000_000_000_000 {
        DateTime::from_timestamp_millis(val)
    } else {
        DateTime::from_timestamp(val, 0)
    }
}

/// Converts matched `rsigma` [`FieldMatch`] entries into a JSON object map.
pub fn field_matches_to_json(matches: &[FieldMatch]) -> Value {
    let mut map = Map::new();
    for m in matches {
        match map.get_mut(&m.field) {
            None => {
                map.insert(m.field.clone(), m.value.clone());
            }
            Some(existing) => {
                if let Value::Array(arr) = existing {
                    if !arr.contains(&m.value) {
                        arr.push(m.value.clone());
                    }
                } else if *existing != m.value {
                    let prev = existing.clone();
                    *existing = Value::Array(vec![prev, m.value.clone()]);
                }
            }
        }
    }
    Value::Object(map)
}

fn collect_leaf_paths(
    val: &Value,
    prefix: &str,
    depth: usize,
    max_fields: usize,
    out: &mut BTreeSet<String>,
) {
    if out.len() >= max_fields || depth > 4 {
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if out.len() >= max_fields {
                    break;
                }
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                match v {
                    Value::Object(_) if depth < 4 => {
                        collect_leaf_paths(v, &next, depth + 1, max_fields, out);
                    }
                    Value::Array(arr) if depth < 4 && arr.first().is_some_and(Value::is_object) => {
                        if let Some(first) = arr.first() {
                            collect_leaf_paths(first, &next, depth + 1, max_fields, out);
                        }
                    }
                    Value::Array(_) => {
                        out.insert(next);
                    }
                    _ => {
                        out.insert(next);
                    }
                }
            }
        }
        _ if !prefix.is_empty() => {
            out.insert(prefix.to_string());
        }
        _ => {}
    }
}

/// Extracts sorted dotted leaf field paths from `raw_json` up to depth 4, capped at `max_fields`.
pub fn extract_observed_field_paths(raw_json: &Value, max_fields: usize) -> Vec<String> {
    if max_fields == 0 {
        return Vec::new();
    }
    let mut out = BTreeSet::new();
    collect_leaf_paths(raw_json, "", 0, max_fields, &mut out);
    out.into_iter().collect()
}

/// Extracts `(host, vendor, product)` metadata from a decoded log payload when present.
pub fn extract_source_fingerprint(
    raw_json: &Value,
    detected_format: &str,
    detected_schema: &str,
) -> (Option<String>, Option<String>, Option<String>) {
    const HOST_FIELDS: [&str; 7] = [
        "host.name",
        "agent.hostname",
        "Computer",
        "winlog.computer_name",
        "hostname",
        "dvc",
        "awsRegion",
    ];
    let host = HOST_FIELDS
        .iter()
        .find_map(|f| lookup_json_path(raw_json, f).and_then(value_as_nonempty_string));

    let vendor = lookup_json_path(raw_json, "deviceVendor")
        .or_else(|| lookup_json_path(raw_json, "vendor"))
        .or_else(|| lookup_json_path(raw_json, "event.provider"))
        .and_then(value_as_nonempty_string)
        .or_else(|| {
            if detected_schema.starts_with("aws_") {
                Some("AWS".to_string())
            } else if detected_schema.starts_with("ecs_") {
                Some("Elastic".to_string())
            } else {
                None
            }
        });

    let product = lookup_json_path(raw_json, "deviceProduct")
        .or_else(|| lookup_json_path(raw_json, "product"))
        .or_else(|| lookup_json_path(raw_json, "eventSource"))
        .or_else(|| lookup_json_path(raw_json, "winlog.channel"))
        .or_else(|| lookup_json_path(raw_json, "app_name"))
        .and_then(value_as_nonempty_string)
        .or_else(|| {
            if detected_format == "cef" {
                Some("CEF Firewall".to_string())
            } else if detected_schema == "aws_cloudtrail" {
                Some("CloudTrail".to_string())
            } else {
                None
            }
        });

    (host, vendor, product)
}
