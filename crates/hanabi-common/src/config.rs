use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("invalid agent config field '{field}': {message}")]
pub struct ConfigValidationError {
    pub field: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfig {
    #[serde(default = "default_sync_interval_secs")]
    pub sync_interval_secs: u64,
    #[serde(default = "default_heartbeat_interval_secs")]
    pub heartbeat_interval_secs: u64,
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    #[serde(default = "default_flush_interval_ms")]
    pub flush_interval_ms: u64,
    #[serde(default = "default_buffer_cap")]
    pub buffer_cap: usize,
    #[serde(default)]
    pub enable_correlation: bool,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            sync_interval_secs: default_sync_interval_secs(),
            heartbeat_interval_secs: default_heartbeat_interval_secs(),
            batch_size: default_batch_size(),
            flush_interval_ms: default_flush_interval_ms(),
            buffer_cap: default_buffer_cap(),
            enable_correlation: false,
        }
    }
}

fn default_sync_interval_secs() -> u64 {
    15
}
fn default_heartbeat_interval_secs() -> u64 {
    15
}
fn default_batch_size() -> usize {
    100
}
fn default_flush_interval_ms() -> u64 {
    1000
}
fn default_buffer_cap() -> usize {
    10000
}

fn validate_range<T: PartialOrd + std::fmt::Display>(
    field: &'static str,
    val: T,
    min: T,
    max: T,
) -> Result<(), ConfigValidationError> {
    if val < min || val > max {
        return Err(ConfigValidationError {
            field,
            message: format!("must be between {min} and {max} (got {val})"),
        });
    }
    Ok(())
}

impl AgentConfig {
    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        validate_range("sync_interval_secs", self.sync_interval_secs, 5, 3600)?;
        validate_range("heartbeat_interval_secs", self.heartbeat_interval_secs, 5, 300)?;
        validate_range("batch_size", self.batch_size, 1, 5000)?;
        validate_range("flush_interval_ms", self.flush_interval_ms, 100, 60000)?;
        validate_range("buffer_cap", self.buffer_cap, 100, 500000)?;
        Ok(())
    }

    pub fn apply_overrides(&self, overrides: &AgentConfigOverrides) -> Self {
        Self {
            sync_interval_secs: overrides.sync_interval_secs.unwrap_or(self.sync_interval_secs),
            heartbeat_interval_secs: overrides
                .heartbeat_interval_secs
                .unwrap_or(self.heartbeat_interval_secs),
            batch_size: overrides.batch_size.unwrap_or(self.batch_size),
            flush_interval_ms: overrides.flush_interval_ms.unwrap_or(self.flush_interval_ms),
            buffer_cap: overrides.buffer_cap.unwrap_or(self.buffer_cap),
            enable_correlation: overrides.enable_correlation.unwrap_or(self.enable_correlation),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfigOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_size: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flush_interval_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer_cap: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_correlation: Option<bool>,
}

impl AgentConfigOverrides {
    pub fn has_any(&self) -> bool {
        self.sync_interval_secs.is_some()
            || self.heartbeat_interval_secs.is_some()
            || self.batch_size.is_some()
            || self.flush_interval_ms.is_some()
            || self.buffer_cap.is_some()
            || self.enable_correlation.is_some()
    }

    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        if let Some(v) = self.sync_interval_secs {
            validate_range("sync_interval_secs", v, 5, 3600)?;
        }
        if let Some(v) = self.heartbeat_interval_secs {
            validate_range("heartbeat_interval_secs", v, 5, 300)?;
        }
        if let Some(v) = self.batch_size {
            validate_range("batch_size", v, 1, 5000)?;
        }
        if let Some(v) = self.flush_interval_ms {
            validate_range("flush_interval_ms", v, 100, 60000)?;
        }
        if let Some(v) = self.buffer_cap {
            validate_range("buffer_cap", v, 100, 500000)?;
        }
        Ok(())
    }

    pub fn apply_patch(&mut self, patch: AgentConfigPatch) {
        if let Some(v) = patch.sync_interval_secs {
            self.sync_interval_secs = v;
        }
        if let Some(v) = patch.heartbeat_interval_secs {
            self.heartbeat_interval_secs = v;
        }
        if let Some(v) = patch.batch_size {
            self.batch_size = v;
        }
        if let Some(v) = patch.flush_interval_ms {
            self.flush_interval_ms = v;
        }
        if let Some(v) = patch.buffer_cap {
            self.buffer_cap = v;
        }
        if let Some(v) = patch.enable_correlation {
            self.enable_correlation = v;
        }
    }
}

fn deserialize_patch_field<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentConfigPatch {
    #[serde(default, deserialize_with = "deserialize_patch_field")]
    pub sync_interval_secs: Option<Option<u64>>,
    #[serde(default, deserialize_with = "deserialize_patch_field")]
    pub heartbeat_interval_secs: Option<Option<u64>>,
    #[serde(default, deserialize_with = "deserialize_patch_field")]
    pub batch_size: Option<Option<usize>>,
    #[serde(default, deserialize_with = "deserialize_patch_field")]
    pub flush_interval_ms: Option<Option<u64>>,
    #[serde(default, deserialize_with = "deserialize_patch_field")]
    pub buffer_cap: Option<Option<usize>>,
    #[serde(default, deserialize_with = "deserialize_patch_field")]
    pub enable_correlation: Option<Option<bool>>,
}

pub fn format_config_version(global_version: i64, override_version: i64) -> String {
    format!("g{global_version}-o{override_version}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        let cfg = AgentConfig::default();
        assert_eq!(cfg.sync_interval_secs, 15);
        assert_eq!(cfg.heartbeat_interval_secs, 15);
        assert_eq!(cfg.batch_size, 100);
        assert_eq!(cfg.flush_interval_ms, 1000);
        assert_eq!(cfg.buffer_cap, 10000);
        assert!(!cfg.enable_correlation);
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
    }

    #[test]
    fn overrides_merge_and_patch_clear_works() {
        let base = AgentConfig::default();
        let mut overrides = AgentConfigOverrides::default();

        let patch_set: AgentConfigPatch =
            serde_json::from_str(r#"{"batch_size": 250, "enable_correlation": true}"#).unwrap();
        overrides.apply_patch(patch_set);
        let merged = base.apply_overrides(&overrides);
        assert_eq!(merged.batch_size, 250);
        assert!(merged.enable_correlation);
        assert_eq!(merged.sync_interval_secs, 15);
        assert!(overrides.has_any());

        // Setting batch_size to null clears only batch_size; omitting enable_correlation keeps it true.
        let patch_clear: AgentConfigPatch =
            serde_json::from_str(r#"{"batch_size": null}"#).unwrap();
        overrides.apply_patch(patch_clear);
        let merged2 = base.apply_overrides(&overrides);
        assert_eq!(merged2.batch_size, 100);
        assert!(merged2.enable_correlation);
        assert!(overrides.has_any());

        let patch_clear_all: AgentConfigPatch =
            serde_json::from_str(r#"{"enable_correlation": null}"#).unwrap();
        overrides.apply_patch(patch_clear_all);
        assert!(!overrides.has_any());
    }

    #[test]
    fn format_config_version_matches_spec() {
        assert_eq!(format_config_version(3, 2), "g3-o2");
    }
}
