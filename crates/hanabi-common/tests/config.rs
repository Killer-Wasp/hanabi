use hanabi_common::config::{
    AgentConfig, AgentConfigOverrides, AgentConfigPatch, format_config_version,
};

#[test]
fn default_config_is_valid() {
    let cfg = AgentConfig::default();
    assert_eq!(cfg.sync_interval_secs, 15);
    assert_eq!(cfg.heartbeat_interval_secs, 15);
    assert_eq!(cfg.batch_size, 100);
    assert_eq!(cfg.flush_interval_ms, 1000);
    assert_eq!(cfg.buffer_cap, 10000);
    assert!(!cfg.enable_correlation);
    assert!(!cfg.sample_tap_enabled);
    assert_eq!(cfg.sample_tap_cap_per_schema, 10);
    assert!(cfg.validate().is_ok());
}

#[test]
fn config_validation_rejects_out_of_range_values() {
    let mut cfg = AgentConfig {
        sync_interval_secs: 4,
        ..Default::default()
    };
    assert!(cfg.validate().is_err());
    cfg.sync_interval_secs = 3601;
    assert!(cfg.validate().is_err());
    cfg.sync_interval_secs = 5;
    assert!(cfg.validate().is_ok());

    cfg.heartbeat_interval_secs = 4;
    assert!(cfg.validate().is_err());
    cfg.heartbeat_interval_secs = 301;
    assert!(cfg.validate().is_err());
    cfg.heartbeat_interval_secs = 300;
    assert!(cfg.validate().is_ok());

    cfg.batch_size = 0;
    assert!(cfg.validate().is_err());
    cfg.batch_size = 5001;
    assert!(cfg.validate().is_err());
    cfg.batch_size = 5000;
    assert!(cfg.validate().is_ok());

    cfg.flush_interval_ms = 99;
    assert!(cfg.validate().is_err());
    cfg.flush_interval_ms = 60001;
    assert!(cfg.validate().is_err());
    cfg.flush_interval_ms = 60000;
    assert!(cfg.validate().is_ok());

    cfg.buffer_cap = 99;
    assert!(cfg.validate().is_err());
    cfg.buffer_cap = 500001;
    assert!(cfg.validate().is_err());
    cfg.buffer_cap = 500000;
    assert!(cfg.validate().is_ok());

    cfg.sample_tap_cap_per_schema = 0;
    assert!(cfg.validate().is_err());
    cfg.sample_tap_cap_per_schema = 101;
    assert!(cfg.validate().is_err());
    cfg.sample_tap_cap_per_schema = 25;
    assert!(cfg.validate().is_ok());
}

#[test]
fn overrides_merge_and_patch_clear_works() {
    let base = AgentConfig::default();
    let mut overrides = AgentConfigOverrides::default();

    let patch_set: AgentConfigPatch = serde_json::from_str(
        r#"{"batch_size": 250, "enable_correlation": true, "sample_tap_enabled": true, "sample_tap_cap_per_schema": 20}"#,
    )
    .unwrap();
    overrides.apply_patch(patch_set);
    let merged = base.apply_overrides(&overrides);
    assert_eq!(merged.batch_size, 250);
    assert!(merged.enable_correlation);
    assert!(merged.sample_tap_enabled);
    assert_eq!(merged.sample_tap_cap_per_schema, 20);
    assert_eq!(merged.sync_interval_secs, 15);
    assert!(overrides.has_any());

    // Setting batch_size to null clears only batch_size; omitting enable_correlation keeps it true.
    let patch_clear: AgentConfigPatch = serde_json::from_str(r#"{"batch_size": null}"#).unwrap();
    overrides.apply_patch(patch_clear);
    let merged2 = base.apply_overrides(&overrides);
    assert_eq!(merged2.batch_size, 100);
    assert!(merged2.enable_correlation);
    assert!(merged2.sample_tap_enabled);
    assert!(overrides.has_any());

    let patch_clear_all: AgentConfigPatch = serde_json::from_str(
        r#"{"enable_correlation": null, "sample_tap_enabled": null, "sample_tap_cap_per_schema": null}"#,
    )
    .unwrap();
    overrides.apply_patch(patch_clear_all);
    assert!(!overrides.has_any());
}

#[test]
fn format_config_version_matches_spec() {
    assert_eq!(format_config_version(3, 2), "g3-o2");
}
