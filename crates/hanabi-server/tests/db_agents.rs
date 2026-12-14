use chrono::{Duration, Utc};
use hanabi_common::config::AgentConfig;
use hanabi_common::dto::{DerivedAgentStatus, ReportedStatus};
use hanabi_server::db::agents::compute_derived_status;

#[test]
fn derived_status_follows_exact_spec_precedence_and_threshold() {
    let now = Utc::now();
    let mut cfg = AgentConfig::default(); // heartbeat_interval_secs = 15 -> threshold = max(60, 45) = 60

    // 1. Revoked beats everything
    assert_eq!(
        compute_derived_status(Some(now), ReportedStatus::Healthy, now, &cfg, now),
        DerivedAgentStatus::Revoked
    );
    assert_eq!(
        compute_derived_status(Some(now), ReportedStatus::Offline, now, &cfg, now),
        DerivedAgentStatus::Revoked
    );

    // 2. Offline beats stale/degraded/online
    assert_eq!(
        compute_derived_status(
            None,
            ReportedStatus::Offline,
            now - Duration::seconds(500),
            &cfg,
            now
        ),
        DerivedAgentStatus::Offline
    );

    // 3. Stale when elapsed > max(60, hb * 3)
    assert_eq!(
        compute_derived_status(
            None,
            ReportedStatus::Healthy,
            now - Duration::seconds(60),
            &cfg,
            now
        ),
        DerivedAgentStatus::Online
    );
    assert_eq!(
        compute_derived_status(
            None,
            ReportedStatus::Healthy,
            now - Duration::seconds(61),
            &cfg,
            now
        ),
        DerivedAgentStatus::Stale
    );

    // Dynamic threshold when heartbeat_interval_secs = 30 -> threshold = 90s
    cfg.heartbeat_interval_secs = 30;
    assert_eq!(
        compute_derived_status(
            None,
            ReportedStatus::Degraded,
            now - Duration::seconds(85),
            &cfg,
            now
        ),
        DerivedAgentStatus::Degraded
    );
    assert_eq!(
        compute_derived_status(
            None,
            ReportedStatus::Degraded,
            now - Duration::seconds(91),
            &cfg,
            now
        ),
        DerivedAgentStatus::Stale
    );

    // 4/5. Degraded vs Online
    assert_eq!(
        compute_derived_status(None, ReportedStatus::Degraded, now, &cfg, now),
        DerivedAgentStatus::Degraded
    );
    assert_eq!(
        compute_derived_status(None, ReportedStatus::Healthy, now, &cfg, now),
        DerivedAgentStatus::Online
    );
}
