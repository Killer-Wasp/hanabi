use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

/// Error returned when an [`AgentConfig`] or [`AgentConfigOverrides`] field is out of bounds.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("invalid agent config field '{field}': {message}")]
pub struct ConfigValidationError {
    /// Name of the invalid configuration field.
    pub field: &'static str,
    /// Human-readable description of the allowed range and received value.
    pub message: String,
}

/// Server-managed runtime configuration applied to an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfig {
    /// Interval in seconds between rule-bundle sync polls (`5..=3600`).
    #[serde(default = "default_sync_interval_secs")]
    pub sync_interval_secs: u64,
    /// Interval in seconds between agent heartbeats (`5..=300`).
    #[serde(default = "default_heartbeat_interval_secs")]
    pub heartbeat_interval_secs: u64,
    /// Maximum number of alerts sent per batch (`1..=5000`).
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    /// Maximum buffer flush delay in milliseconds (`100..=60000`).
    #[serde(default = "default_flush_interval_ms")]
    pub flush_interval_ms: u64,
    /// Maximum number of alerts retained in the in-memory ring buffer (`100..=500000`).
    #[serde(default = "default_buffer_cap")]
    pub buffer_cap: usize,
    /// Whether Sigma correlation rules are evaluated on the agent.
    #[serde(default)]
    pub enable_correlation: bool,
    /// Whether bounded on-demand live sample tapping is active on the agent.
    #[serde(default)]
    pub sample_tap_enabled: bool,
    /// Maximum number of live sample events retained per schema between heartbeats (`1..=100`).
    #[serde(default = "default_sample_tap_cap_per_schema")]
    pub sample_tap_cap_per_schema: usize,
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
            sample_tap_enabled: false,
            sample_tap_cap_per_schema: default_sample_tap_cap_per_schema(),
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
fn default_sample_tap_cap_per_schema() -> usize {
    10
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
    /// Validates that every field falls within its permitted operational bounds.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigValidationError`] if any field is outside its allowed range.
    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        validate_range("sync_interval_secs", self.sync_interval_secs, 5, 3600)?;
        validate_range(
            "heartbeat_interval_secs",
            self.heartbeat_interval_secs,
            5,
            300,
        )?;
        validate_range("batch_size", self.batch_size, 1, 5000)?;
        validate_range("flush_interval_ms", self.flush_interval_ms, 100, 60000)?;
        validate_range("buffer_cap", self.buffer_cap, 100, 500000)?;
        validate_range(
            "sample_tap_cap_per_schema",
            self.sample_tap_cap_per_schema,
            1,
            100,
        )?;
        Ok(())
    }

    /// Returns a new [`AgentConfig`] with any set fields in `overrides` taking precedence.
    pub fn apply_overrides(&self, overrides: &AgentConfigOverrides) -> Self {
        Self {
            sync_interval_secs: overrides
                .sync_interval_secs
                .unwrap_or(self.sync_interval_secs),
            heartbeat_interval_secs: overrides
                .heartbeat_interval_secs
                .unwrap_or(self.heartbeat_interval_secs),
            batch_size: overrides.batch_size.unwrap_or(self.batch_size),
            flush_interval_ms: overrides
                .flush_interval_ms
                .unwrap_or(self.flush_interval_ms),
            buffer_cap: overrides.buffer_cap.unwrap_or(self.buffer_cap),
            enable_correlation: overrides
                .enable_correlation
                .unwrap_or(self.enable_correlation),
            sample_tap_enabled: overrides
                .sample_tap_enabled
                .unwrap_or(self.sample_tap_enabled),
            sample_tap_cap_per_schema: overrides
                .sample_tap_cap_per_schema
                .unwrap_or(self.sample_tap_cap_per_schema),
        }
    }
}

/// Per-agent configuration overrides layered over the global [`AgentConfig`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfigOverrides {
    /// Optional override for `sync_interval_secs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_interval_secs: Option<u64>,
    /// Optional override for `heartbeat_interval_secs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_interval_secs: Option<u64>,
    /// Optional override for `batch_size`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_size: Option<usize>,
    /// Optional override for `flush_interval_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flush_interval_ms: Option<u64>,
    /// Optional override for `buffer_cap`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer_cap: Option<usize>,
    /// Optional override for `enable_correlation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_correlation: Option<bool>,
    /// Optional override for `sample_tap_enabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_tap_enabled: Option<bool>,
    /// Optional override for `sample_tap_cap_per_schema`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_tap_cap_per_schema: Option<usize>,
}

impl AgentConfigOverrides {
    /// Returns `true` if at least one override field is currently set.
    pub fn has_any(&self) -> bool {
        self.sync_interval_secs.is_some()
            || self.heartbeat_interval_secs.is_some()
            || self.batch_size.is_some()
            || self.flush_interval_ms.is_some()
            || self.buffer_cap.is_some()
            || self.enable_correlation.is_some()
            || self.sample_tap_enabled.is_some()
            || self.sample_tap_cap_per_schema.is_some()
    }

    /// Validates that every populated override field falls within allowed bounds.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigValidationError`] if any present override is out of range.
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
        if let Some(v) = self.sample_tap_cap_per_schema {
            validate_range("sample_tap_cap_per_schema", v, 1, 100)?;
        }
        Ok(())
    }

    /// Applies a JSON merge-patch update, clearing fields set to `Some(None)` and preserving `None`.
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
        if let Some(v) = patch.sample_tap_enabled {
            self.sample_tap_enabled = v;
        }
        if let Some(v) = patch.sample_tap_cap_per_schema {
            self.sample_tap_cap_per_schema = v;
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

/// Partial merge-patch payload for updating [`AgentConfigOverrides`].
///
/// Outer `None` means the JSON key was omitted (preserve existing override);
/// `Some(None)` means JSON `null` (clear the override).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentConfigPatch {
    /// Patch for `sync_interval_secs`.
    #[serde(default, deserialize_with = "deserialize_patch_field")]
    pub sync_interval_secs: Option<Option<u64>>,
    /// Patch for `heartbeat_interval_secs`.
    #[serde(default, deserialize_with = "deserialize_patch_field")]
    pub heartbeat_interval_secs: Option<Option<u64>>,
    /// Patch for `batch_size`.
    #[serde(default, deserialize_with = "deserialize_patch_field")]
    pub batch_size: Option<Option<usize>>,
    /// Patch for `flush_interval_ms`.
    #[serde(default, deserialize_with = "deserialize_patch_field")]
    pub flush_interval_ms: Option<Option<u64>>,
    /// Patch for `buffer_cap`.
    #[serde(default, deserialize_with = "deserialize_patch_field")]
    pub buffer_cap: Option<Option<usize>>,
    /// Patch for `enable_correlation`.
    #[serde(default, deserialize_with = "deserialize_patch_field")]
    pub enable_correlation: Option<Option<bool>>,
    /// Patch for `sample_tap_enabled`.
    #[serde(default, deserialize_with = "deserialize_patch_field")]
    pub sample_tap_enabled: Option<Option<bool>>,
    /// Patch for `sample_tap_cap_per_schema`.
    #[serde(default, deserialize_with = "deserialize_patch_field")]
    pub sample_tap_cap_per_schema: Option<Option<usize>>,
}

/// Formats the combined global and per-agent override versions as `g<global>-o<override>`.
pub fn format_config_version(global_version: i64, override_version: i64) -> String {
    format!("g{global_version}-o{override_version}")
}
