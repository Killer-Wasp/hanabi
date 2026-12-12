use std::collections::HashMap;

use chrono::{DateTime, Utc};
use rsigma_eval::{
    CorrelationConfig, EvalError, Event, FieldMatch, LogSourceExtractor, MatchDetailLevel,
    OnUnknown, Pipeline, RoutingConfig, RoutingPlan, SchemaBinding, SchemaClassifier,
    SchemaRouter, resolve_builtin_pipeline,
};
use rsigma_parser::SigmaCollection;
use rsigma_runtime::input::{
    EventInputDecoded, SyslogConfig, parse_cef, parse_json, parse_logfmt, parse_plain,
    parse_syslog,
};
use serde_json::{Map, Value, json};

pub struct DecodedLog {
    pub event: EventInputDecoded,
    pub detected_format: &'static str,
    pub raw_json: Value,
    pub had_parse_error: bool,
}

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
            EventInputDecoded::Syslog(s)
                if s.fields().iter().any(|(k, _)| k != "_raw") =>
            {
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

pub fn build_hanabi_router(
    collection: &SigmaCollection,
    enable_correlation: bool,
) -> Result<SchemaRouter, EvalError> {
    let mut coll = collection.clone();
    if !enable_correlation {
        coll.correlations.clear();
    }

    let routing_cfg = RoutingConfig {
        on_unknown: OnUnknown::Passthrough,
        bindings: vec![
            SchemaBinding {
                schema: "ecs_windows".to_string(),
                pipelines: vec!["ecs_windows".to_string()],
                logsource: None,
            },
            SchemaBinding {
                schema: "ecs_linux".to_string(),
                pipelines: vec!["ecs_linux".to_string()],
                logsource: None,
            },
            SchemaBinding {
                schema: "sysmon".to_string(),
                pipelines: vec!["sysmon".to_string()],
                logsource: None,
            },
        ],
        default_pipelines: Vec::new(),
        aliases: HashMap::new(),
    };

    let plan = RoutingPlan::from_config(&routing_cfg);
    let mut pipeline_sets: Vec<Vec<Pipeline>> = Vec::with_capacity(plan.pipeline_sets().len());
    for set in plan.pipeline_sets() {
        let mut resolved = Vec::with_capacity(set.len());
        for name in set {
            if let Some(res) = resolve_builtin_pipeline(name) {
                resolved.push(res?);
            }
        }
        pipeline_sets.push(resolved);
    }

    SchemaRouter::build(
        &coll,
        SchemaClassifier::builtin(),
        plan,
        pipeline_sets,
        CorrelationConfig::default(),
        false,
        MatchDetailLevel::Summary,
        Some(LogSourceExtractor::new()),
        false,
    )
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

#[cfg(test)]
mod tests {
    use super::*;
    use rsigma_parser::parse_sigma_yaml;
    use serde_json::json;

    #[test]
    fn decodes_ecs_json_cef_syslog_logfmt_and_plain() {
        let ecs = r#"{"ecs":{"version":"8.11"},"host":{"name":"win-01","os":{"type":"windows"}},"process":{"command_line":"powershell -enc AAAA"}}"#;
        let d_ecs = decode_log_line(ecs).unwrap();
        assert_eq!(d_ecs.detected_format, "json");
        assert!(!d_ecs.had_parse_error);
        let classifier = SchemaClassifier::builtin();
        assert_eq!(classify_schema(&classifier, &d_ecs), "ecs_windows");

        let cef = "CEF:0|Vendor|Product|1.0|100|SQL Injection Attempt|9|src=10.0.0.5 dst=10.0.0.10 suser=alice";
        let d_cef = decode_log_line(cef).unwrap();
        assert_eq!(d_cef.detected_format, "cef");
        assert_eq!(classify_schema(&classifier, &d_cef), "cef");

        let syslog = "<34>Oct 11 22:14:15 db01 sshd[1234]: Failed password for root from 192.0.2.10 port 22 ssh2";
        let d_sys = decode_log_line(syslog).unwrap();
        assert_eq!(d_sys.detected_format, "syslog");
        assert_eq!(classify_schema(&classifier, &d_sys), "syslog");

        let logfmt = "ts=2026-01-01T00:00:00Z level=warn user=bob action=login";
        let d_lf = decode_log_line(logfmt).unwrap();
        assert_eq!(d_lf.detected_format, "logfmt");

        let plain = "unexpected kernel panic on eth0";
        let d_plain = decode_log_line(plain).unwrap();
        assert_eq!(d_plain.detected_format, "plain");
        assert!(!d_plain.had_parse_error);

        let broken_json = r#"{"host": "unterminated"#;
        let d_bad = decode_log_line(broken_json).unwrap();
        assert_eq!(d_bad.detected_format, "plain");
        assert!(d_bad.had_parse_error);
        assert_eq!(d_bad.raw_json, json!({"raw": broken_json}));
    }

    #[test]
    fn entity_extraction_respects_precedence_nested_and_flat() {
        assert_eq!(
            extract_entity_key(&json!({
                "host": {"name": "nested-host"},
                "agent": {"hostname": "agent-1"},
                "user": {"name": "alice"}
            })),
            "nested-host"
        );
        assert_eq!(
            extract_entity_key(&json!({
                "host.name": "flat-host",
                "Computer": "WIN-PC"
            })),
            "flat-host"
        );
        assert_eq!(
            extract_entity_key(&json!({
                "agent": {"hostname": "beats-agent"},
                "Computer": "WIN-PC"
            })),
            "beats-agent"
        );
        assert_eq!(
            extract_entity_key(&json!({
                "Computer": "WIN-PC",
                "winlog": {"computer_name": "WIN-LOG"}
            })),
            "WIN-PC"
        );
        assert_eq!(
            extract_entity_key(&json!({
                "winlog.computer_name": "WIN-LOG",
                "user": {"name": "bob"}
            })),
            "WIN-LOG"
        );
        assert_eq!(
            extract_entity_key(&json!({
                "user": {"name": "bob"},
                "source": {"ip": "1.2.3.4"}
            })),
            "bob"
        );
        assert_eq!(
            extract_entity_key(&json!({"source": {"ip": "1.2.3.4"}})),
            "1.2.3.4"
        );
        assert_eq!(extract_entity_key(&json!({"raw": "hello"})), "unknown");
    }

    #[test]
    fn router_evaluates_ecs_windows_rule_via_builtin_pipeline() {
        let yaml = r#"
title: Encoded PowerShell
id: 11111111-1111-1111-1111-111111111111
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains: '-enc'
  condition: selection
level: high
"#;
        let collection = parse_sigma_yaml(yaml).unwrap();
        let router = build_hanabi_router(&collection, false).unwrap();
        let line = r#"{"ecs":{"version":"8.11"},"host":{"name":"ws-01","os":{"type":"windows"}},"event":{"category":["process"],"type":["start"]},"process":{"command_line":"powershell.exe -enc ZQBjAGgAbwA="}}"#;
        let decoded = decode_log_line(line).unwrap();
        let results = router.detect_batch(&[&decoded.event]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].len(), 1);
        assert_eq!(results[0][0].header.rule_title, "Encoded PowerShell");
    }
}
