use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{AgentConfig, AgentConfigOverrides};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceType {
    Kinesis,
    Http,
    File,
    Stdin,
}

impl SourceType {
    pub fn as_str(&self) -> &'static str {
        match self {
            SourceType::Kinesis => "kinesis",
            SourceType::Http => "http",
            SourceType::File => "file",
            SourceType::Stdin => "stdin",
        }
    }
}

impl fmt::Display for SourceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SourceType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "kinesis" => Ok(SourceType::Kinesis),
            "http" => Ok(SourceType::Http),
            "file" => Ok(SourceType::File),
            "stdin" => Ok(SourceType::Stdin),
            other => Err(format!("unknown source_type: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportedStatus {
    Healthy,
    Degraded,
    Offline,
}

impl ReportedStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReportedStatus::Healthy => "healthy",
            ReportedStatus::Degraded => "degraded",
            ReportedStatus::Offline => "offline",
        }
    }
}

impl fmt::Display for ReportedStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReportedStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "healthy" => Ok(ReportedStatus::Healthy),
            "degraded" => Ok(ReportedStatus::Degraded),
            "offline" => Ok(ReportedStatus::Offline),
            other => Err(format!("unknown reported_status: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DerivedAgentStatus {
    Online,
    Degraded,
    Stale,
    Offline,
    Revoked,
}

impl DerivedAgentStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            DerivedAgentStatus::Online => "online",
            DerivedAgentStatus::Degraded => "degraded",
            DerivedAgentStatus::Stale => "stale",
            DerivedAgentStatus::Offline => "offline",
            DerivedAgentStatus::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterStatus {
    Open,
    Investigating,
    TruePositive,
    FalsePositive,
    Benign,
}

impl ClusterStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ClusterStatus::Open => "open",
            ClusterStatus::Investigating => "investigating",
            ClusterStatus::TruePositive => "true_positive",
            ClusterStatus::FalsePositive => "false_positive",
            ClusterStatus::Benign => "benign",
        }
    }
}

impl FromStr for ClusterStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(ClusterStatus::Open),
            "investigating" => Ok(ClusterStatus::Investigating),
            "true_positive" => Ok(ClusterStatus::TruePositive),
            "false_positive" => Ok(ClusterStatus::FalsePositive),
            "benign" => Ok(ClusterStatus::Benign),
            other => Err(format!("unknown cluster status: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkType {
    Webhook,
    SplunkHec,
}

impl SinkType {
    pub fn as_str(&self) -> &'static str {
        match self {
            SinkType::Webhook => "webhook",
            SinkType::SplunkHec => "splunk_hec",
        }
    }
}

impl FromStr for SinkType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "webhook" => Ok(SinkType::Webhook),
            "splunk_hec" => Ok(SinkType::SplunkHec),
            other => Err(format!("unknown sink_type: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    ActiveHealthy,
    EnabledNoTelemetry,
    DisabledOnly,
}

// ============================================================================
// Agent Control Plane DTOs
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub agent_id: String,
    pub source_type: SourceType,
    pub binary_version: String,
    pub client_nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub agent_secret: String,
    pub server_id: Uuid,
    pub server_pubkey: String,
    pub server_signature: String,
    pub timestamp_unix_secs: i64,
    pub config_version: String,
    pub config: AgentConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeRequest {
    pub agent_id: String,
    pub source_type: SourceType,
    pub binary_version: String,
    pub client_nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeResponse {
    pub server_id: Uuid,
    pub timestamp_unix_secs: i64,
    pub server_signature: String,
    pub config_version: String,
    pub config: AgentConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleBundleItem {
    pub id: Uuid,
    pub sigma_id: String,
    pub yaml_content: String,
    pub version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleBundleResponse {
    pub etag: String,
    pub rules: Vec<RuleBundleItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertEvent {
    pub rule_id: Uuid,
    pub rule_title: String,
    pub severity: String,
    pub detected_format: String,
    pub detected_schema: String,
    pub matched_fields: serde_json::Value,
    pub raw_event: serde_json::Value,
    pub event_ts: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertBatchRequest {
    pub alerts: Vec<AlertEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertBatchResponse {
    pub accepted: usize,
    pub new_clusters: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    pub reported_status: ReportedStatus,
    pub uptime_secs: u64,
    pub binary_version: String,
    pub config_version: String,
    pub rule_version: String,
    pub eps: f64,
    pub alerts_per_min: f64,
    pub events_total: u64,
    pub alerts_total: u64,
    pub dropped_alerts: u64,
    pub parse_errors: u64,
    #[serde(default)]
    pub format_counts: HashMap<String, u64>,
    #[serde(default)]
    pub schema_counts: HashMap<String, u64>,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    pub server_time: DateTime<Utc>,
    pub config_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<AgentConfig>,
}

// ============================================================================
// Management & Dashboard DTOs
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerIdentityResponse {
    pub server_id: Uuid,
    pub server_pubkey: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEnrollmentTokenRequest {
    pub name: String,
    #[serde(default)]
    pub max_uses: Option<i32>,
    #[serde(default)]
    pub expires_in_secs: Option<i64>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEnrollmentTokenResponse {
    pub id: Uuid,
    pub name: String,
    pub token: String,
    pub max_uses: Option<i32>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentTokenSummary {
    pub id: Uuid,
    pub name: String,
    pub max_uses: Option<i32>,
    pub used_count: i32,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalSettingsResponse {
    pub config: AgentConfig,
    pub version: i64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSummary {
    pub agent_id: String,
    pub source_type: SourceType,
    pub binary_version: String,
    pub uptime_secs: i64,
    pub reported_status: ReportedStatus,
    pub status: DerivedAgentStatus,
    pub effective_config: AgentConfig,
    pub config_overrides: AgentConfigOverrides,
    pub has_overrides: bool,
    pub config_version: String,
    pub acked_config_version: String,
    pub eps: f64,
    pub alerts_per_min: f64,
    pub events_total: i64,
    pub alerts_total: i64,
    pub dropped_alerts: i64,
    pub format_counts: HashMap<String, u64>,
    pub schema_counts: HashMap<String, u64>,
    pub rule_version: String,
    pub last_error: Option<String>,
    pub enrolled_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub last_heartbeat_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterSummary {
    pub id: Uuid,
    pub cluster_key: String,
    pub rule_id: Uuid,
    pub rule_title: String,
    pub severity: String,
    pub entity_key: String,
    pub window_start: DateTime<Utc>,
    pub hit_count: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub status: ClusterStatus,
    pub disposition_note: String,
    pub detected_format: String,
    pub detected_schema: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRecord {
    pub id: Uuid,
    pub cluster_id: Uuid,
    pub agent_id: String,
    pub rule_id: Uuid,
    pub severity: String,
    pub entity_key: String,
    pub detected_format: String,
    pub detected_schema: String,
    pub matched_fields: serde_json::Value,
    pub raw_event: serde_json::Value,
    pub event_ts: DateTime<Utc>,
    pub ingested_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterDetailResponse {
    pub cluster: ClusterSummary,
    pub alerts: Vec<AlertRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaginatedClustersResponse {
    pub items: Vec<ClusterSummary>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateDispositionRequest {
    pub status: ClusterStatus,
    #[serde(default)]
    pub disposition_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSummary {
    pub id: Uuid,
    pub sigma_id: String,
    pub title: String,
    pub description: String,
    pub level: String,
    pub logsource_product: Option<String>,
    pub logsource_category: Option<String>,
    pub logsource_service: Option<String>,
    pub mitre_tags: Vec<String>,
    pub yaml_content: String,
    pub enabled: bool,
    pub pack_name: String,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRuleRequest {
    pub yaml_content: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub pack_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateRuleRequest {
    #[serde(default)]
    pub yaml_content: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub pack_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LintRequest {
    pub yaml_content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LintDiagnostic {
    pub rule: String,
    pub severity: String,
    pub message: String,
    pub path: String,
    pub line: Option<u32>,
    pub column: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LintResponse {
    pub valid: bool,
    pub diagnostics: Vec<LintDiagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleTestRequest {
    #[serde(default)]
    pub yaml_content: Option<String>,
    #[serde(default)]
    pub rule_ids: Option<Vec<Uuid>>,
    pub sample_logs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchedRuleInfo {
    pub rule_id: Option<Uuid>,
    pub sigma_id: Option<String>,
    pub rule_title: String,
    pub level: String,
    pub matched_fields: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleTestLogResult {
    pub line: String,
    pub detected_format: String,
    pub detected_schema: String,
    pub matched: bool,
    pub matched_rules: Vec<MatchedRuleInfo>,
    pub matched_fields: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleTestResponse {
    pub results: Vec<RuleTestLogResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageRuleRef {
    pub id: Uuid,
    pub sigma_id: String,
    pub title: String,
    pub level: String,
    pub enabled: bool,
    pub logsource_product: Option<String>,
    pub logsource_category: Option<String>,
    pub logsource_service: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageTechnique {
    pub technique_id: String,
    pub tactics: Vec<String>,
    pub status: CoverageStatus,
    pub enabled_rule_count: usize,
    pub total_rule_count: usize,
    pub expected_schemas: Vec<String>,
    pub observed_schemas: Vec<String>,
    pub rules: Vec<CoverageRuleRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageTactic {
    pub tactic: String,
    pub techniques: Vec<CoverageTechnique>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageResponse {
    pub active_agents: usize,
    pub observed_schemas: HashMap<String, u64>,
    pub tactics: Vec<CoverageTactic>,
    pub techniques: Vec<CoverageTechnique>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SinkSummary {
    pub id: Uuid,
    pub name: String,
    pub sink_type: SinkType,
    pub endpoint_url: String,
    pub has_auth_header: bool,
    pub min_severity: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSinkRequest {
    pub name: String,
    pub sink_type: SinkType,
    pub endpoint_url: String,
    #[serde(default)]
    pub auth_header: String,
    #[serde(default = "default_min_severity")]
    pub min_severity: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateSinkRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub sink_type: Option<SinkType>,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub auth_header: Option<String>,
    #[serde(default)]
    pub min_severity: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SinkTestResponse {
    pub success: bool,
    pub status_code: Option<u16>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum SseEvent {
    AlertCluster(ClusterSummary),
    AgentStatus(AgentSummary),
}

fn default_min_severity() -> String {
    "medium".to_string()
}

fn default_true() -> bool {
    true
}
