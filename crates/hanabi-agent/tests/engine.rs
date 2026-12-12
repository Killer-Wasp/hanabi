use hanabi_agent::engine::EngineHandle;
use hanabi_agent::metrics::AgentMetrics;
use hanabi_common::dto::RuleBundleItem;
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
