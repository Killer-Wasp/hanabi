use hanabi_agent::sources::otlp::extract_otlp_json_logs;
use hanabi_common::decode::{build_hanabi_router, classify_schema, decode_log_line};
use rsigma_eval::SchemaClassifier;
use rsigma_parser::parse_sigma_yaml;

#[test]
fn extracts_otlp_logs_fixture_and_matches_ecs_windows_rule() {
    let fixture = include_bytes!("../../../fixtures/otlp-logs.json");
    let lines = extract_otlp_json_logs(fixture).unwrap();
    assert_eq!(lines.len(), 2);

    let decoded = decode_log_line(&lines[0]).unwrap();
    assert_eq!(decoded.detected_format, "json");
    let schema = classify_schema(&SchemaClassifier::builtin(), &decoded);
    assert_eq!(schema, "ecs_windows");

    let ps_rule = include_str!("../../../rules/euc-windows/powershell_encoded_command.yml");
    let coll = parse_sigma_yaml(ps_rule).unwrap();
    let router = build_hanabi_router(&coll, false).unwrap();
    let hits = router.detect_batch(&[&decoded.event]);
    assert_eq!(hits[0].len(), 1);
}
