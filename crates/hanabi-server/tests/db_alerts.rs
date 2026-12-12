use chrono::{TimeZone, Utc};
use hanabi_server::db::alerts::compute_cluster_bucket;
use uuid::Uuid;

#[test]
fn cluster_bucket_groups_events_in_same_15_min_window() {
    let rule_id = Uuid::parse_str("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa").unwrap();
    let t1 = Utc.with_ymd_and_hms(2026, 12, 12, 10, 1, 5).unwrap();
    let t2 = Utc.with_ymd_and_hms(2026, 12, 12, 10, 14, 59).unwrap();
    let t3 = Utc.with_ymd_and_hms(2026, 12, 12, 10, 15, 0).unwrap();

    let (w1, k1) = compute_cluster_bucket(rule_id, "win-01", t1);
    let (w2, k2) = compute_cluster_bucket(rule_id, "win-01", t2);
    let (w3, k3) = compute_cluster_bucket(rule_id, "win-01", t3);
    let (_, k_other_host) = compute_cluster_bucket(rule_id, "win-02", t1);

    assert_eq!(w1, Utc.with_ymd_and_hms(2026, 12, 12, 10, 0, 0).unwrap());
    assert_eq!(w1, w2);
    assert_eq!(k1, k2);
    assert_eq!(w3, Utc.with_ymd_and_hms(2026, 12, 12, 10, 15, 0).unwrap());
    assert_ne!(k1, k3);
    assert_ne!(k1, k_other_host);
}
