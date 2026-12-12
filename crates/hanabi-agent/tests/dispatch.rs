use chrono::Utc;
use hanabi_agent::dispatch::AlertBuffer;
use hanabi_common::dto::AlertEvent;
use serde_json::json;
use uuid::Uuid;

fn dummy_alert(title: &str) -> AlertEvent {
    AlertEvent {
        rule_id: Uuid::new_v4(),
        rule_title: title.to_string(),
        severity: "high".to_string(),
        detected_format: "json".to_string(),
        detected_schema: "ecs_windows".to_string(),
        matched_fields: json!({}),
        raw_event: json!({"title": title}),
        event_ts: Utc::now(),
    }
}

#[test]
fn buffer_drops_oldest_when_full_and_pops_in_batches() {
    let mut buf = AlertBuffer::default();
    assert!(!buf.push(dummy_alert("a1"), 3));
    assert!(!buf.push(dummy_alert("a2"), 3));
    assert!(!buf.push(dummy_alert("a3"), 3));
    // 4th insert drops oldest ("a1")
    assert!(buf.push(dummy_alert("a4"), 3));
    assert_eq!(buf.len(), 3);

    let batch = buf.pop_batch(2);
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0].rule_title, "a2");
    assert_eq!(batch[1].rule_title, "a3");
    assert_eq!(buf.len(), 1);
}
