use std::thread;
use std::time::Duration;

use chrono::Utc;
use hanabi_agent::metrics::AgentMetrics;
use hanabi_common::dto::LiveSampleEvent;
use serde_json::json;

#[test]
fn metrics_tracks_schema_parse_errors_fields_and_discovered_sources() {
    let metrics = AgentMetrics::new();

    let ecs_payload = json!({
        "host": {"name": "win-01"},
        "process": {"command_line": "whoami"},
        "user": {"name": "alice"}
    });
    let bad_payload = json!({"raw": "{bad json"});

    metrics.record_event_details("json", "ecs_windows", false, &ecs_payload);
    metrics.record_event_details("json", "ecs_windows", false, &ecs_payload);
    metrics.record_event_details("plain", "unknown", true, &bad_payload);

    thread::sleep(Duration::from_millis(120));
    let snap = metrics.snapshot(false);

    assert_eq!(snap.events_total, 3);
    assert_eq!(snap.parse_errors, 1);
    assert_eq!(snap.schema_parse_errors.get("unknown").copied(), Some(1));
    assert_eq!(snap.schema_parse_errors.get("ecs_windows").copied(), None);

    let ecs_fields = snap.schema_fields.get("ecs_windows").unwrap();
    assert!(ecs_fields.contains(&"host.name".to_string()));
    assert!(ecs_fields.contains(&"process.command_line".to_string()));
    assert!(ecs_fields.contains(&"user.name".to_string()));

    let ecs_src = snap
        .discovered_sources
        .iter()
        .find(|s| s.schema == "ecs_windows" && s.format == "json")
        .unwrap();
    assert_eq!(ecs_src.events_total, 2);
    assert_eq!(ecs_src.parse_errors, 0);
    assert_eq!(ecs_src.hosts, vec!["win-01".to_string()]);
    assert!(ecs_src.live_eps > 0.0);
}

#[test]
fn sample_tap_respects_per_schema_cap_and_disable_clears() {
    let metrics = AgentMetrics::new();
    metrics.set_sample_tap(true, 2);

    for i in 0..4 {
        metrics.record_sample_tap(LiveSampleEvent {
            schema: "ecs_windows".into(),
            format: "json".into(),
            raw_line: format!("line-{i}"),
            decoded_json: json!({"idx": i}),
            matched_rule_titles: Vec::new(),
            matched_fields: json!({}),
            captured_at: Utc::now(),
        });
    }

    let drained = metrics.drain_sample_taps(10);
    assert_eq!(drained.len(), 2);
    assert_eq!(drained[0].raw_line, "line-3");
    assert_eq!(drained[1].raw_line, "line-2");

    metrics.record_sample_tap(LiveSampleEvent {
        schema: "cef".into(),
        format: "cef".into(),
        raw_line: "cef-1".into(),
        decoded_json: json!({}),
        matched_rule_titles: Vec::new(),
        matched_fields: json!({}),
        captured_at: Utc::now(),
    });
    metrics.set_sample_tap(false, 10);
    assert!(metrics.drain_sample_taps(10).is_empty());
}
