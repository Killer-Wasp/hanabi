use hanabi_common::decode::{
    build_hanabi_router, classify_schema, decode_log_line, extract_entity_key,
};
use rsigma_eval::SchemaClassifier;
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
