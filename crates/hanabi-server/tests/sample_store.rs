use chrono::Utc;
use hanabi_common::dto::LiveSampleEvent;
use hanabi_server::sample_store::SampleTapStore;
use serde_json::json;

#[test]
fn sample_tap_store_filters_and_caps_records() {
    let mut store = SampleTapStore::new();
    store.push_batch(
        "agent-a",
        vec![
            LiveSampleEvent {
                schema: "ecs_windows".into(),
                format: "json".into(),
                raw_line: "win-1".into(),
                decoded_json: json!({"a": 1}),
                matched_rule_titles: vec!["Rule A".into()],
                matched_fields: json!({"a": 1}),
                captured_at: Utc::now(),
            },
            LiveSampleEvent {
                schema: "cef".into(),
                format: "cef".into(),
                raw_line: "cef-1".into(),
                decoded_json: json!({"src": "1.2.3.4"}),
                matched_rule_titles: Vec::new(),
                matched_fields: json!({}),
                captured_at: Utc::now(),
            },
        ],
    );
    store.push_batch(
        "agent-b",
        vec![LiveSampleEvent {
            schema: "ecs_windows".into(),
            format: "json".into(),
            raw_line: "win-2".into(),
            decoded_json: json!({"a": 2}),
            matched_rule_titles: Vec::new(),
            matched_fields: json!({}),
            captured_at: Utc::now(),
        }],
    );

    assert_eq!(store.query(None, None, 10).len(), 3);
    assert_eq!(store.query(Some("ecs_windows"), None, 10).len(), 2);
    assert_eq!(store.query(None, Some("agent-b"), 10).len(), 1);
    assert_eq!(
        store.query(Some("ecs_windows"), Some("agent-a"), 10).len(),
        1
    );
    assert_eq!(store.query(None, None, 1).len(), 1);
}
