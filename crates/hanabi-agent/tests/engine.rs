use std::collections::HashMap;

use hanabi_agent::engine::EngineHandle;
use hanabi_agent::metrics::AgentMetrics;
use hanabi_common::dto::{
    PipelineBundleItem, PipelineRoutingBundle, RuleBundleItem, SchemaPipelineBinding,
};
use uuid::Uuid;

fn rule_item(id: Uuid, yaml: &str) -> RuleBundleItem {
    RuleBundleItem {
        id,
        sigma_id: id.to_string(),
        yaml_content: yaml.to_string(),
        version: 1,
    }
}

#[test]
fn hot_reload_swaps_atomically_and_invalid_bundle_keeps_previous_engine() {
    let handle = EngineHandle::new(false);
    let metrics = AgentMetrics::new();
    let id1 = Uuid::new_v4();
    let yaml1 = format!(
        "title: Whoami Test\nid: {id1}\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel:\n    CommandLine|contains: whoami\n  condition: sel\nlevel: medium\n"
    );

    handle
        .reload_bundle("v1".into(), vec![rule_item(id1, &yaml1)], false)
        .unwrap();
    assert_eq!(handle.current_rule_version(), "v1");

    let log = r#"{"ecs":{"version":"8.11"},"host":{"name":"h1","os":{"type":"windows"}},"process":{"command_line":"whoami"}}"#;
    assert_eq!(handle.evaluate_line(log, &metrics).len(), 1);

    // Invalid bundle must error and leave v1 active.
    let bad_yaml = "title: [unclosed";
    assert!(
        handle
            .reload_bundle("v2".into(), vec![rule_item(id1, bad_yaml)], false)
            .is_err()
    );
    let bad_regex = "title: Bad Regex\nlogsource:\n  product: windows\ndetection:\n  sel:\n    CommandLine|re: '[unclosed'\n  condition: sel\n";
    assert!(
        handle
            .reload_bundle("v2".into(), vec![rule_item(id1, bad_regex)], false)
            .is_err()
    );
    assert_eq!(handle.current_rule_version(), "v1");
    assert_eq!(handle.evaluate_line(log, &metrics).len(), 1);

    // Toggle correlation mode live using cached bundle.
    handle.recompile_for_correlation(true).unwrap();
    assert!(handle.correlation_enabled());
    assert_eq!(handle.evaluate_line(log, &metrics).len(), 1);
}

#[test]
fn sigma_filter_suppresses_matching_detection_and_tap_captures_when_enabled() {
    let handle = EngineHandle::new(false);
    let metrics = AgentMetrics::new();

    let rule_id = Uuid::new_v4();
    let rule_sigma_id = "11111111-1111-1111-1111-111111111111";
    let rule_yaml = format!(
        "title: Whoami Recon\nid: {rule_sigma_id}\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel:\n    CommandLine|contains: whoami\n  condition: sel\nlevel: medium\n"
    );

    let filter_id = Uuid::new_v4();
    let filter_yaml = format!(
        "title: Suppress MDM Whoami\nid: 22222222-2222-2222-2222-222222222222\nlogsource:\n  product: windows\n  category: process_creation\nfilter:\n  rules:\n    - {rule_sigma_id}\n  sel:\n    host.name: mdm-host\n  condition: not sel\n"
    );

    handle
        .reload_bundle(
            "v-filter".into(),
            vec![
                RuleBundleItem {
                    id: rule_id,
                    sigma_id: rule_sigma_id.to_string(),
                    yaml_content: rule_yaml,
                    version: 1,
                },
                RuleBundleItem {
                    id: filter_id,
                    sigma_id: "22222222-2222-2222-2222-222222222222".to_string(),
                    yaml_content: filter_yaml,
                    version: 1,
                },
            ],
            false,
        )
        .unwrap();

    // Tapping disabled initially: no samples buffered.
    let benign_log = r#"{"ecs":{"version":"8.11"},"host":{"name":"mdm-host","os":{"type":"windows"}},"process":{"command_line":"whoami"}}"#;
    let alert_log = r#"{"ecs":{"version":"8.11"},"host":{"name":"fin-01","os":{"type":"windows"}},"process":{"command_line":"whoami"}}"#;
    assert_eq!(handle.evaluate_line(benign_log, &metrics).len(), 0);
    assert!(metrics.drain_sample_taps(10).is_empty());

    // Enable tapping with cap 2 per schema and verify capture + suppression.
    metrics.set_sample_tap(true, 2);
    assert_eq!(handle.evaluate_line(benign_log, &metrics).len(), 0);
    assert_eq!(handle.evaluate_line(alert_log, &metrics).len(), 1);
    assert_eq!(handle.evaluate_line(alert_log, &metrics).len(), 1);

    let taps = metrics.drain_sample_taps(10);
    assert_eq!(taps.len(), 2);
    assert_eq!(taps[0].schema, "ecs_windows");
    assert_eq!(taps[0].matched_rule_titles, vec!["Whoami Recon"]);
    assert!(metrics.drain_sample_taps(10).is_empty());
}

#[test]
fn custom_pipeline_routing_evaluates_and_survives_correlation_recompile() {
    let handle = EngineHandle::new(false);
    let metrics = AgentMetrics::new();

    let rule_id = Uuid::new_v4();
    let rule_yaml = r#"
title: Custom Field Match
id: 33333333-3333-3333-3333-333333333333
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|contains: badcmd
  condition: sel
level: high
"#;

    let pipe_yaml = r#"
name: custom_agent_map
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
            name: "custom_agent_map".into(),
            description: String::new(),
            yaml_content: pipe_yaml.into(),
            priority: 10,
            version: 1,
        }],
        bindings: vec![SchemaPipelineBinding {
            schema: "vendor_custom".into(),
            pipelines: vec!["custom_agent_map".into()],
            logsource_product: Some("windows".into()),
            logsource_category: None,
            logsource_service: None,
        }],
        default_pipelines: Vec::new(),
        aliases: HashMap::from([("generic_json".into(), "vendor_custom".into())]),
        version: 1,
        schema_yaml: None,
    };

    handle
        .reload_bundle_with_routing(
            "v-pipe".into(),
            vec![rule_item(rule_id, rule_yaml)],
            false,
            Some(routing),
        )
        .unwrap();

    let log = r#"{"custom":{"cmd":"run badcmd --now"},"host":{"name":"ws-9"}}"#;
    assert_eq!(handle.evaluate_line(log, &metrics).len(), 1);

    handle.recompile_for_correlation(true).unwrap();
    assert_eq!(handle.evaluate_line(log, &metrics).len(), 1);
}
