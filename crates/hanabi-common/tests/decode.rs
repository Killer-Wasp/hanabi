use std::collections::HashMap;

use hanabi_common::decode::{
    build_hanabi_router, build_hanabi_router_with_pipelines, classify_schema, decode_log_line,
    extract_entity_key, extract_observed_field_paths, extract_source_fingerprint,
    list_builtin_pipelines, validate_pipeline_yaml,
};
use hanabi_common::dto::{PipelineBundleItem, PipelineRoutingBundle, SchemaPipelineBinding};
use rsigma_eval::SchemaClassifier;
use rsigma_parser::parse_sigma_yaml;
use serde_json::json;
use uuid::Uuid;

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

#[test]
fn custom_pipeline_and_schema_alias_translate_fields() {
    let builtins = list_builtin_pipelines();
    assert!(builtins.iter().any(|b| b.name == "ecs_windows"));

    let pipeline_yaml = r#"
name: custom_vendor_map
priority: 15
transformations:
  - id: map_cmd
    type: field_name_mapping
    mapping:
      CommandLine: vendor.proc.cmdline
"#;
    let (pname, prio) = validate_pipeline_yaml(pipeline_yaml).unwrap();
    assert_eq!(pname, "custom_vendor_map");
    assert_eq!(prio, 15);
    assert!(validate_pipeline_yaml("name: ''\ntransformations: []").is_err());

    let rule_yaml = r#"
title: Vendor Cmd Rule
id: 33333333-3333-3333-3333-333333333333
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|contains: 'whoami'
  condition: sel
level: medium
"#;
    let collection = parse_sigma_yaml(rule_yaml).unwrap();
    let routing = PipelineRoutingBundle {
        pipelines: vec![PipelineBundleItem {
            id: Uuid::new_v4(),
            name: "custom_vendor_map".to_string(),
            description: "Maps vendor cmdline".to_string(),
            yaml_content: pipeline_yaml.to_string(),
            priority: 15,
            version: 1,
        }],
        bindings: vec![SchemaPipelineBinding {
            schema: "vendor_alias".to_string(),
            pipelines: vec!["custom_vendor_map".to_string()],
            logsource_product: Some("windows".to_string()),
            logsource_category: None,
            logsource_service: None,
        }],
        default_pipelines: Vec::new(),
        aliases: HashMap::from([("generic_json".to_string(), "vendor_alias".to_string())]),
        version: 1,
        schema_yaml: None,
    };

    let router = build_hanabi_router_with_pipelines(&collection, false, Some(&routing)).unwrap();
    let line = r#"{"vendor":{"proc":{"cmdline":"whoami /priv"}},"host":{"name":"v-host"}}"#;
    let decoded = decode_log_line(line).unwrap();
    let results = router.detect_batch(&[&decoded.event]);
    assert_eq!(results[0].len(), 1);
    assert_eq!(results[0][0].header.rule_title, "Vendor Cmd Rule");
}

#[test]
fn extracts_observed_fields_and_source_fingerprint() {
    let payload = json!({
        "host": {"name": "fw-01"},
        "deviceVendor": "Palo Alto Networks",
        "deviceProduct": "PAN-OS",
        "src": "10.0.0.1"
    });
    let fields = extract_observed_field_paths(&payload, 10);
    assert!(fields.contains(&"host.name".to_string()));
    assert!(fields.contains(&"deviceVendor".to_string()));
    assert!(fields.contains(&"src".to_string()));

    let (host, vendor, product) = extract_source_fingerprint(&payload, "cef", "cef");
    assert_eq!(host.as_deref(), Some("fw-01"));
    assert_eq!(vendor.as_deref(), Some("Palo Alto Networks"));
    assert_eq!(product.as_deref(), Some("PAN-OS"));
}
