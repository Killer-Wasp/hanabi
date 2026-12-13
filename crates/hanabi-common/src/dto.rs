use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{AgentConfig, AgentConfigOverrides};

/// Ingestion source configured for an agent instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceType {
    /// AWS Kinesis Data Stream consumer.
    Kinesis,
    /// HTTP and OTLP JSON ingest listener.
    Http,
    /// Local log file reader/tailer.
    File,
    /// Standard input line stream.
    Stdin,
}

impl SourceType {
    /// Returns the lowercase `snake_case` wire representation.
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

/// Self-reported operational health sent by an agent in heartbeats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportedStatus {
    /// Agent is running without degraded errors.
    Healthy,
    /// Agent encountered a non-fatal error (e.g., buffer drop or compile error).
    Degraded,
    /// Agent is shutting down gracefully.
    Offline,
}

impl ReportedStatus {
    /// Returns the lowercase `snake_case` wire representation.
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

/// Server-computed agent lifecycle status derived from revocation, reported status, and heartbeat age.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DerivedAgentStatus {
    /// Agent is healthy and heartbeating within its staleness window.
    Online,
    /// Agent reported a degraded condition within its staleness window.
    Degraded,
    /// Agent missed heartbeats beyond `max(60s, heartbeat_interval * 3)`.
    Stale,
    /// Agent reported graceful offline shutdown.
    Offline,
    /// Agent credential has been revoked by an administrator.
    Revoked,
}

impl DerivedAgentStatus {
    /// Returns the lowercase `snake_case` wire representation.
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

/// Triage disposition assigned to an alert cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterStatus {
    /// Newly created or unreviewed alert cluster.
    Open,
    /// Analyst investigation is in progress.
    Investigating,
    /// Confirmed malicious or policy-violating activity.
    TruePositive,
    /// Rule matched benign traffic erroneously.
    FalsePositive,
    /// Expected administrative or authorized activity.
    Benign,
}

impl ClusterStatus {
    /// Returns the lowercase `snake_case` wire representation.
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

/// Supported outbound alert delivery sink integrations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkType {
    /// Generic JSON HTTP POST webhook.
    Webhook,
    /// Splunk HTTP Event Collector endpoint.
    SplunkHec,
}

impl SinkType {
    /// Returns the lowercase `snake_case` wire representation.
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

/// Live MITRE ATT&CK coverage classification for a technique.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    /// All enabled rules mapped to the technique have active matching schema telemetry.
    ActiveHealthy,
    /// Multiple enabled rules exist; some have matching telemetry and others do not.
    Partial,
    /// Enabled rules exist, but no active agent is reporting matching log schemas.
    EnabledNoTelemetry,
    /// No enabled rule exists, but live telemetry for an expected schema is actively streaming.
    DataReadyNoRule,
    /// Only disabled rules map to this technique and no matching telemetry is streaming.
    DisabledOnly,
}

/// Classification kind for a stored Sigma YAML document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// Standard single-event Sigma detection rule.
    #[default]
    Detection,
    /// Stateful multi-event Sigma correlation rule.
    Correlation,
    /// Sigma filter / suppression policy excluding benign matches from target rules.
    Filter,
}

impl RuleKind {
    /// Returns the lowercase `snake_case` wire representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleKind::Detection => "detection",
            RuleKind::Correlation => "correlation",
            RuleKind::Filter => "filter",
        }
    }
}

impl fmt::Display for RuleKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RuleKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "detection" => Ok(RuleKind::Detection),
            "correlation" => Ok(RuleKind::Correlation),
            "filter" => Ok(RuleKind::Filter),
            other => Err(format!("unknown rule_kind: {other}")),
        }
    }
}

/// Category of schema telemetry drift or parser degradation detected across active agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaDriftKind {
    /// Schema previously observed events, but current live EPS has dropped to zero.
    SilentSource,
    /// Record/JSON parse failure rate exceeds acceptable threshold.
    HighParseErrorRate,
    /// An enabled Sigma rule references a field never observed in recent schema payloads.
    MissingRequiredField,
}

/// Warning describing detected schema drift or parser degradation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaDriftWarning {
    /// Classification of the drift warning.
    pub kind: SchemaDriftKind,
    /// Affected classified schema label.
    pub schema: String,
    /// Human-readable diagnostic summary.
    pub message: String,
    /// Titles of enabled Sigma rules impacted by this drift warning.
    #[serde(default)]
    pub affected_rules: Vec<String>,
}

/// Per-schema parser health and live telemetry summary across active agents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaHealthSummary {
    /// Classified log schema label.
    pub schema: String,
    /// Total cumulative events observed for this schema.
    pub events_total: u64,
    /// Total cumulative parse errors observed for this schema.
    pub parse_errors: u64,
    /// Ratio of cleanly parsed events (`0.0..=1.0`).
    pub parse_success_rate: f64,
    /// Aggregate live events per second across active agents.
    pub live_eps: f64,
    /// Number of active agents reporting this schema.
    pub active_agents: usize,
    /// Sampled leaf field paths observed for this schema.
    #[serde(default)]
    pub observed_fields: Vec<String>,
    /// Active drift or parser health warnings for this schema.
    #[serde(default)]
    pub drift_warnings: Vec<SchemaDriftWarning>,
}

/// Industry or environment weighting preset for ATT&CK coverage scoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageWeightPreset {
    /// Equal weight across all techniques (`1.0`).
    #[default]
    Balanced,
    /// Emphasizes Windows endpoint execution, credential access, and discovery techniques.
    EnterpriseWindows,
    /// Emphasizes AWS CloudTrail initial access, IAM, and defense evasion techniques.
    CloudAws,
    /// Emphasizes Linux host execution, privilege escalation, and SSH credential access.
    LinuxServer,
    /// Emphasizes perimeter/network exploitation and ingress tool transfer techniques.
    NetworkEdge,
}

impl CoverageWeightPreset {
    /// Returns the lowercase `snake_case` wire representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            CoverageWeightPreset::Balanced => "balanced",
            CoverageWeightPreset::EnterpriseWindows => "enterprise_windows",
            CoverageWeightPreset::CloudAws => "cloud_aws",
            CoverageWeightPreset::LinuxServer => "linux_server",
            CoverageWeightPreset::NetworkEdge => "network_edge",
        }
    }
}

impl fmt::Display for CoverageWeightPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CoverageWeightPreset {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "balanced" => Ok(CoverageWeightPreset::Balanced),
            "enterprise_windows" => Ok(CoverageWeightPreset::EnterpriseWindows),
            "cloud_aws" => Ok(CoverageWeightPreset::CloudAws),
            "linux_server" => Ok(CoverageWeightPreset::LinuxServer),
            "network_edge" => Ok(CoverageWeightPreset::NetworkEdge),
            other => Err(format!("unknown coverage weight preset: {other}")),
        }
    }
}

/// Operational health state of a discovered telemetry source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceHealthStatus {
    /// Source is streaming cleanly with minimal parse errors.
    Healthy,
    /// Source has elevated parse errors, drift warnings, or degraded reporting agents.
    Degraded,
    /// Source previously observed events, but live EPS has dropped to zero.
    Silent,
}

// ============================================================================
// Agent Control Plane DTOs
// ============================================================================

/// Request sent by an agent during initial enrollment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// Unique identifier for the enrolling agent.
    pub agent_id: String,
    /// Input source type configured on the agent.
    pub source_type: SourceType,
    /// Semantic version of the running agent binary.
    pub binary_version: String,
    /// Client-generated base64 nonce signed by the server in [`EnrollResponse`].
    pub client_nonce: String,
}

/// Server response issued upon successful agent enrollment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    /// Newly provisioned per-agent bearer secret.
    pub agent_secret: String,
    /// Unique server UUID.
    pub server_id: Uuid,
    /// Base64-encoded Ed25519 verifying key of the server.
    pub server_pubkey: String,
    /// Ed25519 signature over the enrollment handshake claims.
    pub server_signature: String,
    /// Server signing timestamp in Unix seconds.
    pub timestamp_unix_secs: i64,
    /// Initial effective configuration version (`g<global>-o<override>`).
    pub config_version: String,
    /// Initial effective agent configuration.
    pub config: AgentConfig,
}

/// Request sent by an already-enrolled agent to verify server identity on startup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeRequest {
    /// Agent identifier matching the authenticated bearer credential.
    pub agent_id: String,
    /// Input source type configured on the agent.
    pub source_type: SourceType,
    /// Semantic version of the running agent binary.
    pub binary_version: String,
    /// Client-generated base64 nonce signed by the server in [`HandshakeResponse`].
    pub client_nonce: String,
}

/// Server response authenticating its identity and returning current agent configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeResponse {
    /// Unique server UUID.
    pub server_id: Uuid,
    /// Server signing timestamp in Unix seconds.
    pub timestamp_unix_secs: i64,
    /// Ed25519 signature over the handshake claims.
    pub server_signature: String,
    /// Effective configuration version (`g<global>-o<override>`).
    pub config_version: String,
    /// Current effective agent configuration.
    pub config: AgentConfig,
}

/// Single enabled Sigma rule delivered inside a [`RuleBundleResponse`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleBundleItem {
    /// Database UUID of the rule.
    pub id: Uuid,
    /// Sigma rule `id` field.
    pub sigma_id: String,
    /// Raw Sigma YAML source.
    pub yaml_content: String,
    /// Monotonic rule revision number.
    pub version: i64,
}

/// Bundle of enabled Sigma rules, optional pipeline routing, and deterministic ETag returned to agents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleBundleResponse {
    /// Deterministic SHA-256 ETag of the active rule set and pipeline routing.
    pub etag: String,
    /// Enabled Sigma rules (including filters and correlations) in deterministic order.
    pub rules: Vec<RuleBundleItem>,
    /// Optional server-managed processing pipeline and schema routing configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipeline_routing: Option<PipelineRoutingBundle>,
}

/// Detection alert emitted by an agent for a matching log event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertEvent {
    /// Database UUID of the matched rule.
    pub rule_id: Uuid,
    /// Title of the matched Sigma rule.
    pub rule_title: String,
    /// Rule severity level (`informational`, `low`, `medium`, `high`, `critical`).
    pub severity: String,
    /// Detected log format (`json`, `cef`, `syslog`, `logfmt`, `plain`).
    pub detected_format: String,
    /// Classified log schema label.
    pub detected_schema: String,
    /// Matched field-value pairs from the rule evaluation.
    pub matched_fields: serde_json::Value,
    /// Decoded raw JSON payload of the triggering event.
    pub raw_event: serde_json::Value,
    /// Timestamp extracted from the log event (or detection time).
    pub event_ts: DateTime<Utc>,
}

/// Batch of alerts uploaded by an agent to `/api/v1/agents/alerts`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertBatchRequest {
    /// Ordered alert events to ingest and cluster.
    pub alerts: Vec<AlertEvent>,
}

/// Summary of alert batch ingestion returned to the agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertBatchResponse {
    /// Number of alert records persisted.
    pub accepted: usize,
    /// Number of new 15-minute alert clusters created.
    pub new_clusters: usize,
}

/// Periodic agent telemetry and status heartbeat payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    /// Agent self-reported health status.
    pub reported_status: ReportedStatus,
    /// Agent process uptime in seconds.
    pub uptime_secs: u64,
    /// Semantic version of the running agent binary.
    pub binary_version: String,
    /// Last configuration version acknowledged by the agent.
    pub config_version: String,
    /// Currently loaded rule bundle ETag.
    pub rule_version: String,
    /// Observed events per second since the prior snapshot.
    pub eps: f64,
    /// Observed alerts per minute since the prior snapshot.
    pub alerts_per_min: f64,
    /// Total events processed since startup.
    pub events_total: u64,
    /// Total alerts emitted since startup.
    pub alerts_total: u64,
    /// Total alerts dropped due to buffer overflow.
    pub dropped_alerts: u64,
    /// Total malformed JSON/record parse errors encountered.
    pub parse_errors: u64,
    /// Cumulative event counts keyed by detected format.
    #[serde(default)]
    pub format_counts: HashMap<String, u64>,
    /// Cumulative event counts keyed by classified schema.
    #[serde(default)]
    pub schema_counts: HashMap<String, u64>,
    /// Cumulative parse error counts keyed by classified schema.
    #[serde(default)]
    pub schema_parse_errors: HashMap<String, u64>,
    /// Observed events per second keyed by classified schema.
    #[serde(default)]
    pub schema_eps: HashMap<String, f64>,
    /// Sampled observed leaf field names keyed by classified schema.
    #[serde(default)]
    pub schema_fields: HashMap<String, Vec<String>>,
    /// Discovered telemetry sources observed by this agent.
    #[serde(default)]
    pub discovered_sources: Vec<AgentDiscoveredSource>,
    /// On-demand bounded live sample tap events captured since the prior heartbeat.
    #[serde(default)]
    pub sample_taps: Vec<LiveSampleEvent>,
    /// Most recent degraded error message, if any.
    #[serde(default)]
    pub last_error: Option<String>,
}

/// Server acknowledgement and optional live configuration update for an agent heartbeat.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    /// Server UTC timestamp.
    pub server_time: DateTime<Utc>,
    /// Current effective configuration version for the agent.
    pub config_version: String,
    /// Present when the agent's acknowledged version differs from `config_version`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<AgentConfig>,
}

// ============================================================================
// Management & Dashboard DTOs
// ============================================================================

/// Server public identity metadata exposed at `/api/v1/server/identity`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerIdentityResponse {
    /// Unique server UUID.
    pub server_id: Uuid,
    /// Base64-encoded Ed25519 verifying key.
    pub server_pubkey: String,
}

/// Request payload for minting a new agent enrollment token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEnrollmentTokenRequest {
    /// Descriptive label for the token.
    pub name: String,
    /// Optional maximum number of agent enrollments allowed.
    #[serde(default)]
    pub max_uses: Option<i32>,
    /// Optional relative lifetime in seconds from creation.
    #[serde(default)]
    pub expires_in_secs: Option<i64>,
    /// Optional explicit UTC expiration timestamp.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Newly created enrollment token response (includes plaintext token once).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEnrollmentTokenResponse {
    /// Database UUID of the token record.
    pub id: Uuid,
    /// Descriptive token label.
    pub name: String,
    /// Plaintext `hanabi_enroll_...` secret (returned only at creation).
    pub token: String,
    /// Optional maximum usage count.
    pub max_uses: Option<i32>,
    /// Optional expiration timestamp.
    pub expires_at: Option<DateTime<Utc>>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Non-secret metadata view of an existing enrollment token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentTokenSummary {
    /// Database UUID of the token record.
    pub id: Uuid,
    /// Descriptive token label.
    pub name: String,
    /// Optional maximum usage count.
    pub max_uses: Option<i32>,
    /// Number of enrollments performed with this token.
    pub used_count: i32,
    /// Optional expiration timestamp.
    pub expires_at: Option<DateTime<Utc>>,
    /// Optional revocation timestamp.
    pub revoked_at: Option<DateTime<Utc>>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Global default agent configuration and version metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalSettingsResponse {
    /// Global default [`AgentConfig`].
    pub config: AgentConfig,
    /// Monotonic global settings version.
    pub version: i64,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Fleet management summary for a single enrolled agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSummary {
    /// Unique agent identifier.
    pub agent_id: String,
    /// Configured input source type.
    pub source_type: SourceType,
    /// Running agent binary version.
    pub binary_version: String,
    /// Reported uptime in seconds.
    pub uptime_secs: i64,
    /// Latest self-reported status.
    pub reported_status: ReportedStatus,
    /// Server-derived lifecycle status.
    pub status: DerivedAgentStatus,
    /// Effective merged [`AgentConfig`].
    pub effective_config: AgentConfig,
    /// Per-agent configuration overrides.
    pub config_overrides: AgentConfigOverrides,
    /// `true` if any per-agent override is set.
    pub has_overrides: bool,
    /// Current target configuration version (`g<global>-o<override>`).
    pub config_version: String,
    /// Last configuration version acknowledged by the agent.
    pub acked_config_version: String,
    /// Latest reported events per second.
    pub eps: f64,
    /// Latest reported alerts per minute.
    pub alerts_per_min: f64,
    /// Cumulative events processed.
    pub events_total: i64,
    /// Cumulative alerts emitted.
    pub alerts_total: i64,
    /// Cumulative alerts dropped.
    pub dropped_alerts: i64,
    /// Cumulative parse errors reported.
    #[serde(default)]
    pub parse_errors: i64,
    /// Event counts keyed by format.
    pub format_counts: HashMap<String, u64>,
    /// Event counts keyed by schema.
    pub schema_counts: HashMap<String, u64>,
    /// Cumulative parse error counts keyed by schema.
    #[serde(default)]
    pub schema_parse_errors: HashMap<String, u64>,
    /// Observed events per second keyed by schema.
    #[serde(default)]
    pub schema_eps: HashMap<String, f64>,
    /// Observed leaf field paths keyed by schema.
    #[serde(default)]
    pub schema_fields: HashMap<String, Vec<String>>,
    /// Discovered telemetry sources reported by this agent.
    #[serde(default)]
    pub discovered_sources: Vec<AgentDiscoveredSource>,
    /// Loaded rule bundle ETag.
    pub rule_version: String,
    /// Latest error reported by the agent, if any.
    pub last_error: Option<String>,
    /// Enrollment timestamp.
    pub enrolled_at: DateTime<Utc>,
    /// Revocation timestamp, if revoked.
    pub revoked_at: Option<DateTime<Utc>>,
    /// Timestamp of the last received heartbeat.
    pub last_heartbeat_at: DateTime<Utc>,
}

/// Summary of an alert cluster grouped by rule, entity, and 15-minute window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterSummary {
    /// Cluster database UUID.
    pub id: Uuid,
    /// Deterministic SHA-256 cluster key.
    pub cluster_key: String,
    /// Triggering rule UUID.
    pub rule_id: Uuid,
    /// Triggering rule title.
    pub rule_title: String,
    /// Triggering rule severity.
    pub severity: String,
    /// Extracted entity clustering key (e.g., host, user, or source IP).
    pub entity_key: String,
    /// Start of the 15-minute UTC aggregation window.
    pub window_start: DateTime<Utc>,
    /// Number of alert hits in this cluster.
    pub hit_count: i64,
    /// Earliest event timestamp in this cluster.
    pub first_seen: DateTime<Utc>,
    /// Latest event timestamp in this cluster.
    pub last_seen: DateTime<Utc>,
    /// Current analyst triage disposition.
    pub status: ClusterStatus,
    /// Analyst disposition notes.
    pub disposition_note: String,
    /// Detected log format of the latest alert.
    pub detected_format: String,
    /// Classified log schema of the latest alert.
    pub detected_schema: String,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Individual persisted alert event belonging to an alert cluster.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRecord {
    /// Alert database UUID.
    pub id: Uuid,
    /// Parent cluster UUID.
    pub cluster_id: Uuid,
    /// Reporting agent identifier.
    pub agent_id: String,
    /// Matched rule UUID.
    pub rule_id: Uuid,
    /// Alert severity.
    pub severity: String,
    /// Extracted entity key.
    pub entity_key: String,
    /// Detected log format.
    pub detected_format: String,
    /// Classified log schema.
    pub detected_schema: String,
    /// Matched field values from evaluation.
    pub matched_fields: serde_json::Value,
    /// Raw decoded JSON event.
    pub raw_event: serde_json::Value,
    /// Event timestamp.
    pub event_ts: DateTime<Utc>,
    /// Server ingestion timestamp.
    pub ingested_at: DateTime<Utc>,
}

/// Detailed view of a cluster together with its member alerts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterDetailResponse {
    /// Cluster metadata summary.
    pub cluster: ClusterSummary,
    /// Member alerts ordered by timestamp.
    pub alerts: Vec<AlertRecord>,
}

/// Paginated list of alert clusters returned by `/api/v1/clusters`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaginatedClustersResponse {
    /// Page of cluster summaries.
    pub items: Vec<ClusterSummary>,
    /// Total matching cluster count before pagination.
    pub total: i64,
    /// Applied page limit.
    pub limit: i64,
    /// Applied page offset.
    pub offset: i64,
}

/// Request payload for updating a cluster's triage disposition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateDispositionRequest {
    /// New cluster triage status.
    pub status: ClusterStatus,
    /// Optional analyst note explaining the disposition.
    #[serde(default)]
    pub disposition_note: Option<String>,
}

/// Stored Sigma rule metadata and YAML source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSummary {
    /// Rule database UUID.
    pub id: Uuid,
    /// Sigma rule `id` string.
    pub sigma_id: String,
    /// Rule title.
    pub title: String,
    /// Rule description.
    pub description: String,
    /// Rule severity level.
    pub level: String,
    /// Optional Sigma `logsource.product`.
    pub logsource_product: Option<String>,
    /// Optional Sigma `logsource.category`.
    pub logsource_category: Option<String>,
    /// Optional Sigma `logsource.service`.
    pub logsource_service: Option<String>,
    /// Normalized MITRE ATT&CK tags extracted from the rule.
    pub mitre_tags: Vec<String>,
    /// Rule document kind (`detection`, `correlation`, or `filter`).
    #[serde(default)]
    pub rule_kind: RuleKind,
    /// Target Sigma rule IDs/titles when `rule_kind` is `filter`.
    #[serde(default)]
    pub filter_target_rules: Vec<String>,
    /// Raw Sigma YAML definition.
    pub yaml_content: String,
    /// Whether the rule is active for agent distribution.
    pub enabled: bool,
    /// Logical pack name grouping related rules.
    pub pack_name: String,
    /// Monotonic revision number.
    pub version: i64,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Request payload for creating a new Sigma rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRuleRequest {
    /// Raw Sigma YAML definition.
    pub yaml_content: String,
    /// Whether the rule starts enabled (defaults to `true` server-side).
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Optional rule pack name.
    #[serde(default)]
    pub pack_name: Option<String>,
}

/// Request payload for updating an existing Sigma rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateRuleRequest {
    /// Optional replacement Sigma YAML definition.
    #[serde(default)]
    pub yaml_content: Option<String>,
    /// Optional enabled toggle.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Optional pack name update.
    #[serde(default)]
    pub pack_name: Option<String>,
}

/// Request payload for linting Sigma YAML without persisting it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LintRequest {
    /// Raw Sigma YAML text to validate.
    pub yaml_content: String,
}

/// Single lint or parse diagnostic emitted by Sigma validation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LintDiagnostic {
    /// Lint rule code or category.
    pub rule: String,
    /// Severity (`"error"` or `"warning"`).
    pub severity: String,
    /// Human-readable diagnostic message.
    pub message: String,
    /// Logical YAML path associated with the diagnostic.
    pub path: String,
    /// Optional 1-based line number.
    pub line: Option<u32>,
    /// Optional 1-based column number.
    pub column: Option<u32>,
}

/// Result of linting a Sigma YAML document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LintResponse {
    /// `true` when parsing succeeded and no error-severity diagnostics were emitted.
    pub valid: bool,
    /// Diagnostics ordered as produced by the parser and linter.
    pub diagnostics: Vec<LintDiagnostic>,
}

/// Request payload for dry-run rule testing against sample log lines.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleTestRequest {
    /// Optional inline Sigma YAML to evaluate.
    #[serde(default)]
    pub yaml_content: Option<String>,
    /// Optional database rule UUIDs to include in the dry-run evaluation.
    #[serde(default)]
    pub rule_ids: Option<Vec<Uuid>>,
    /// Raw sample log lines to decode and evaluate.
    pub sample_logs: Vec<String>,
    /// When `true`, enables multi-event Sigma correlation rule evaluation across `sample_logs`.
    #[serde(default)]
    pub enable_correlation: bool,
    /// When `true`, applies enabled suppression filter rules stored in the database.
    #[serde(default)]
    pub include_active_filters: bool,
    /// When `true` (default), evaluates using server-configured processing pipelines and aliases.
    #[serde(default = "default_true")]
    pub use_configured_pipelines: bool,
}

/// Correlation match details emitted when a multi-event correlation rule fires.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelationMatchInfo {
    /// Correlation rule type (`event_count`, `value_count`, `temporal`, etc.).
    pub correlation_type: String,
    /// Group-by field-value pairs that triggered this correlation window.
    pub group_key: Vec<(String, String)>,
    /// Aggregated count or value that satisfied the correlation threshold.
    pub aggregated_value: f64,
    /// Configured correlation time window in seconds.
    pub timespan_secs: u64,
}

/// Metadata for a rule that matched a sample log line during dry-run testing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchedRuleInfo {
    /// Database UUID when matched against a persisted rule.
    pub rule_id: Option<Uuid>,
    /// Sigma `id` of the matched rule, if present.
    pub sigma_id: Option<String>,
    /// Title of the matched rule.
    pub rule_title: String,
    /// Severity level of the matched rule.
    pub level: String,
    /// Matched field-value pairs for this rule.
    pub matched_fields: serde_json::Value,
    /// `true` when this match came from a stateful correlation rule.
    #[serde(default)]
    pub is_correlation: bool,
    /// Optional correlation details when `is_correlation` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_info: Option<CorrelationMatchInfo>,
}

/// Per-line evaluation result returned by `/api/v1/rules/test`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleTestLogResult {
    /// Original input log line.
    pub line: String,
    /// Detected log format.
    pub detected_format: String,
    /// Classified log schema.
    pub detected_schema: String,
    /// `true` if one or more rules matched this line.
    pub matched: bool,
    /// Details of all matching rules.
    pub matched_rules: Vec<MatchedRuleInfo>,
    /// Aggregated matched fields from the first/primary match.
    pub matched_fields: serde_json::Value,
    /// Decoded JSON representation of the input log line.
    #[serde(default)]
    pub decoded_json: serde_json::Value,
    /// `true` if the event would have matched detection rules but was excluded by a Sigma filter.
    #[serde(default)]
    pub suppressed: bool,
}

/// Aggregated response returned by `/api/v1/rules/test`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleTestResponse {
    /// Evaluation results aligned with the input sample log lines.
    pub results: Vec<RuleTestLogResult>,
}

/// Lightweight rule reference included inside ATT&CK coverage technique entries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageRuleRef {
    /// Rule database UUID.
    pub id: Uuid,
    /// Sigma `id` string.
    pub sigma_id: String,
    /// Rule title.
    pub title: String,
    /// Rule severity level.
    pub level: String,
    /// Whether the rule is enabled.
    pub enabled: bool,
    /// Optional Sigma `logsource.product`.
    pub logsource_product: Option<String>,
    /// Optional Sigma `logsource.category`.
    pub logsource_category: Option<String>,
    /// Optional Sigma `logsource.service`.
    pub logsource_service: Option<String>,
}

/// MITRE ATT&CK technique coverage entry with live telemetry status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageTechnique {
    /// Normalized ATT&CK technique identifier (e.g., `T1059.001`).
    pub technique_id: String,
    /// Associated ATT&CK tactic names.
    pub tactics: Vec<String>,
    /// Live coverage status computed against active agent telemetry.
    pub status: CoverageStatus,
    /// Count of enabled rules mapped to this technique.
    pub enabled_rule_count: usize,
    /// Total count of rules mapped to this technique.
    pub total_rule_count: usize,
    /// Log schemas expected by rules mapped to this technique.
    pub expected_schemas: Vec<String>,
    /// Matching schemas currently observed from active online/degraded agents.
    pub observed_schemas: Vec<String>,
    /// Rules mapped to this technique.
    pub rules: Vec<CoverageRuleRef>,
    /// Alert events observed over the last 24 hours for rules mapped to this technique.
    #[serde(default)]
    pub alert_count_24h: i64,
    /// Applied preset weight for this technique.
    #[serde(default = "default_one_f64")]
    pub weight: f64,
    /// Schema drift or parser health warnings affecting rules in this technique.
    #[serde(default)]
    pub drift_warnings: Vec<SchemaDriftWarning>,
}

/// ATT&CK tactic grouping containing its mapped techniques.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageTactic {
    /// Normalized tactic name.
    pub tactic: String,
    /// Techniques belonging to this tactic.
    pub techniques: Vec<CoverageTechnique>,
}

/// Full ATT&CK coverage response returned by `/api/v1/coverage`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageResponse {
    /// Number of active (`Online` or `Degraded`) agents contributing telemetry.
    pub active_agents: usize,
    /// Sum of observed event counts per schema across active agents.
    pub observed_schemas: HashMap<String, u64>,
    /// Coverage grouped by ATT&CK tactic.
    pub tactics: Vec<CoverageTactic>,
    /// Flat list of all covered ATT&CK techniques.
    pub techniques: Vec<CoverageTechnique>,
    /// Per-schema parser health and drift summaries across active agents.
    #[serde(default)]
    pub schema_health: Vec<SchemaHealthSummary>,
    /// Weighted ATT&CK coverage percentage (`0.0..=100.0`).
    #[serde(default)]
    pub weighted_coverage_pct: f64,
    /// Name of the coverage weighting preset applied.
    #[serde(default = "default_balanced_preset")]
    pub weight_preset: String,
    /// Overall parser health percentage across active schemas (`0.0..=100.0`).
    #[serde(default = "default_hundred_f64")]
    pub overall_parse_health_pct: f64,
}

/// Non-secret summary of a configured outbound alert sink.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SinkSummary {
    /// Sink database UUID.
    pub id: Uuid,
    /// Descriptive sink name.
    pub name: String,
    /// Sink protocol type.
    pub sink_type: SinkType,
    /// Target HTTP endpoint URL.
    pub endpoint_url: String,
    /// `true` when a non-empty authorization header is stored.
    pub has_auth_header: bool,
    /// Minimum alert severity forwarded to this sink.
    pub min_severity: String,
    /// Whether this sink is active.
    pub enabled: bool,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Request payload for creating a new outbound alert sink.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSinkRequest {
    /// Descriptive sink name.
    pub name: String,
    /// Sink protocol type.
    pub sink_type: SinkType,
    /// Target HTTP endpoint URL.
    pub endpoint_url: String,
    /// Optional `Authorization` header value.
    #[serde(default)]
    pub auth_header: String,
    /// Minimum alert severity forwarded (defaults to `"medium"`).
    #[serde(default = "default_min_severity")]
    pub min_severity: String,
    /// Whether the sink starts enabled (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Request payload for updating an existing outbound alert sink.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateSinkRequest {
    /// Optional sink name update.
    #[serde(default)]
    pub name: Option<String>,
    /// Optional sink type update.
    #[serde(default)]
    pub sink_type: Option<SinkType>,
    /// Optional endpoint URL update.
    #[serde(default)]
    pub endpoint_url: Option<String>,
    /// Optional `Authorization` header update.
    #[serde(default)]
    pub auth_header: Option<String>,
    /// Optional minimum severity update.
    #[serde(default)]
    pub min_severity: Option<String>,
    /// Optional enabled toggle.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Result of dispatching a synthetic test event to an outbound sink.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SinkTestResponse {
    /// `true` if the target endpoint returned a 2xx HTTP status.
    pub success: bool,
    /// HTTP status code received from the sink endpoint, if any.
    pub status_code: Option<u16>,
    /// Error description if the request failed or returned non-2xx.
    pub error: Option<String>,
}

/// Server-Sent Events (SSE) payload streamed on `/api/v1/stream/events`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum SseEvent {
    /// Alert cluster created or updated.
    AlertCluster(Box<ClusterSummary>),
    /// Agent status changed (e.g., heartbeat, enrollment, or stale sweep).
    AgentStatus(Box<AgentSummary>),
}

fn default_min_severity() -> String {
    "medium".to_string()
}

fn default_true() -> bool {
    true
}

fn default_one_f64() -> f64 {
    1.0
}

fn default_hundred_f64() -> f64 {
    100.0
}

fn default_balanced_preset() -> String {
    "balanced".to_string()
}

// ============================================================================
// P0 Feature DTOs (Suppression Drafts, Discovered Sources, Live Tap, Pipelines)
// ============================================================================

/// Pre-generated Sigma `filter` YAML draft derived from a triaged alert cluster.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuppressionDraftResponse {
    /// Validated Sigma `filter` YAML snippet ready for editing or saving.
    pub yaml_content: String,
    /// Database UUID of the rule that generated the cluster.
    pub target_rule_id: Uuid,
    /// Sigma rule `id` targeted by the filter.
    pub target_sigma_id: String,
    /// Title of the targeted rule.
    pub target_rule_title: String,
    /// Entity key included in the filter selection.
    pub entity_key: String,
}

/// Per-source telemetry summary reported by an individual `hanabi-agent`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentDiscoveredSource {
    /// Classified log schema label.
    pub schema: String,
    /// Detected wire format (`json`, `cef`, `syslog`, `logfmt`, `plain`).
    pub format: String,
    /// Bounded sample of distinct host/entity identifiers observed on this source.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Extracted vendor name when available (e.g., from CEF header).
    #[serde(default)]
    pub vendor: Option<String>,
    /// Extracted product name when available (e.g., from CEF or ECS).
    #[serde(default)]
    pub product: Option<String>,
    /// Cumulative events processed for this `(schema, format)` pair.
    pub events_total: u64,
    /// Cumulative parse errors encountered for this `(schema, format)` pair.
    pub parse_errors: u64,
    /// Observed events per second for this `(schema, format)` pair.
    pub live_eps: f64,
}

/// Lightweight Sigma rule reference linked to a discovered telemetry source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceRuleRef {
    /// Rule database UUID.
    pub id: Uuid,
    /// Sigma rule `id` string.
    pub sigma_id: String,
    /// Rule title.
    pub title: String,
    /// Rule severity level.
    pub level: String,
    /// Logical pack name.
    pub pack_name: String,
}

/// Fleet-wide aggregated summary of a discovered telemetry source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredSourceSummary {
    /// Classified log schema label.
    pub schema: String,
    /// Detected log format.
    pub format: String,
    /// Agent ingestion source types feeding this source.
    pub source_types: Vec<SourceType>,
    /// Agent IDs actively or historically reporting this source.
    pub agent_ids: Vec<String>,
    /// Distinct hosts/entities observed on this source.
    pub hosts: Vec<String>,
    /// Extracted vendor label, if available.
    pub vendor: Option<String>,
    /// Extracted product label, if available.
    pub product: Option<String>,
    /// Total cumulative events observed.
    pub events_total: u64,
    /// Total cumulative parse errors observed.
    pub parse_errors: u64,
    /// Parser success percentage (`0.0..=100.0`).
    pub parse_success_rate: f64,
    /// Aggregate live events per second.
    pub live_eps: f64,
    /// Derived operational health of this source.
    pub status: SourceHealthStatus,
    /// Alert events generated by this schema over the last 24 hours.
    pub alert_count_24h: i64,
    /// Distinct alert clusters generated by this schema over the last 24 hours.
    pub cluster_count_24h: i64,
    /// Enabled detection/correlation rules applicable to this source.
    pub active_rules: Vec<SourceRuleRef>,
    /// Active drift or parser health warnings for this source.
    pub drift_warnings: Vec<SchemaDriftWarning>,
}

/// Top source ranked by 24-hour alert volume.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopSourceAlertVolume {
    /// Classified log schema label.
    pub schema: String,
    /// Detected log format.
    pub format: String,
    /// Total alert hits in the last 24 hours.
    pub alert_count_24h: i64,
    /// Distinct alert clusters in the last 24 hours.
    pub cluster_count_24h: i64,
    /// Critical severity alert count in the last 24 hours.
    pub critical_count: i64,
    /// High severity alert count in the last 24 hours.
    pub high_count: i64,
    /// Medium severity alert count in the last 24 hours.
    pub medium_count: i64,
}

/// Response returned by `GET /api/v1/sources`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourcesInventoryResponse {
    /// Discovered sources ordered by live EPS and event volume.
    pub sources: Vec<DiscoveredSourceSummary>,
    /// Top sources ordered by 24-hour alert volume.
    pub top_sources_by_alerts: Vec<TopSourceAlertVolume>,
    /// Sum of live EPS across all active sources.
    pub total_live_eps: f64,
    /// Fleet-wide parser success percentage (`0.0..=100.0`).
    pub overall_parse_health_pct: f64,
}

/// Bounded live sample event captured by an agent while `sample_tap_enabled` is active.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveSampleEvent {
    /// Classified log schema label.
    pub schema: String,
    /// Detected wire format.
    pub format: String,
    /// Truncated raw input log line.
    pub raw_line: String,
    /// Decoded JSON representation produced by `hanabi-common`.
    pub decoded_json: serde_json::Value,
    /// Titles of Sigma rules that matched this sample event.
    #[serde(default)]
    pub matched_rule_titles: Vec<String>,
    /// Matched field-value pairs if one or more rules fired.
    #[serde(default)]
    pub matched_fields: serde_json::Value,
    /// UTC timestamp when the agent captured the sample.
    pub captured_at: DateTime<Utc>,
}

/// Live sample tap record tagged with the originating `agent_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveSampleRecord {
    /// Reporting agent identifier.
    pub agent_id: String,
    /// Captured sample event payload.
    pub sample: LiveSampleEvent,
}

/// Response returned by `GET /api/v1/samples`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveSamplesResponse {
    /// Recent live sample tap events ordered newest first.
    pub samples: Vec<LiveSampleRecord>,
    /// Agent IDs that currently have `sample_tap_enabled` active.
    pub tap_enabled_agents: Vec<String>,
}

/// Request payload for `POST /api/v1/agents/{agent_id}/sample-tap`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToggleSampleTapRequest {
    /// Whether live sample tapping should be enabled on the agent.
    pub enabled: bool,
    /// Optional per-schema cap (`1..=100`) to set alongside toggling.
    #[serde(default)]
    pub cap_per_schema: Option<usize>,
}

/// Built-in `rsigma` processing pipeline exposed for inspection and binding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuiltinPipelineInfo {
    /// Built-in pipeline identifier (e.g., `ecs_windows`).
    pub name: String,
    /// Raw YAML source of the built-in pipeline.
    pub yaml_content: String,
}

/// Custom processing pipeline delivered inside an agent [`RuleBundleResponse`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineBundleItem {
    /// Database UUID of the pipeline.
    pub id: Uuid,
    /// Unique pipeline name referenced by schema bindings.
    pub name: String,
    /// Optional human-readable description.
    pub description: String,
    /// Raw `rsigma` processing pipeline YAML.
    pub yaml_content: String,
    /// Pipeline application priority.
    pub priority: i32,
    /// Monotonic pipeline revision number.
    pub version: i64,
}

/// Stored custom `rsigma` processing pipeline metadata and YAML.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineSummary {
    /// Pipeline database UUID.
    pub id: Uuid,
    /// Unique pipeline name.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// Raw `rsigma` pipeline YAML definition.
    pub yaml_content: String,
    /// Application priority.
    pub priority: i32,
    /// Whether the pipeline is enabled for agent distribution.
    pub enabled: bool,
    /// Monotonic revision number.
    pub version: i64,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Request payload for creating a custom processing pipeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePipelineRequest {
    /// Raw `rsigma` processing pipeline YAML.
    pub yaml_content: String,
    /// Optional description text.
    #[serde(default)]
    pub description: Option<String>,
    /// Whether the pipeline starts enabled (defaults to `true`).
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Request payload for updating a custom processing pipeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePipelineRequest {
    /// Optional replacement YAML definition.
    #[serde(default)]
    pub yaml_content: Option<String>,
    /// Optional description update.
    #[serde(default)]
    pub description: Option<String>,
    /// Optional enabled toggle.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Request payload for validating a processing pipeline YAML document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatePipelineRequest {
    /// Raw `rsigma` processing pipeline YAML.
    pub yaml_content: String,
}

/// Result of validating a processing pipeline YAML document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatePipelineResponse {
    /// `true` when `rsigma_eval::parse_pipeline` succeeded.
    pub valid: bool,
    /// Parsed pipeline `name`, if valid.
    pub name: Option<String>,
    /// Parse error description, if invalid.
    pub error: Option<String>,
}

/// Schema-to-pipeline binding entry in [`PipelineRoutingBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaPipelineBinding {
    /// Classified log schema name (e.g., `ecs_windows`, `vendor_ocsf`).
    pub schema: String,
    /// Ordered list of built-in or custom pipeline names to apply for this schema.
    #[serde(default)]
    pub pipelines: Vec<String>,
    /// Optional implied Sigma `logsource.product` for conflict-based pruning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logsource_product: Option<String>,
    /// Optional implied Sigma `logsource.category` for conflict-based pruning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logsource_category: Option<String>,
    /// Optional implied Sigma `logsource.service` for conflict-based pruning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logsource_service: Option<String>,
}

/// Server-managed processing pipeline, schema binding, and schema alias configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PipelineRoutingBundle {
    /// Enabled custom processing pipelines referenced by bindings.
    #[serde(default)]
    pub pipelines: Vec<PipelineBundleItem>,
    /// Schema-to-pipeline bindings.
    #[serde(default)]
    pub bindings: Vec<SchemaPipelineBinding>,
    /// Default pipelines applied to unbound or unknown schemas.
    #[serde(default)]
    pub default_pipelines: Vec<String>,
    /// Schema aliases (`alias_schema -> canonical_schema`).
    #[serde(default)]
    pub aliases: HashMap<String, String>,
    /// Monotonic routing configuration version used in rule bundle ETag computation.
    #[serde(default)]
    pub version: i64,
    /// Optional editable schema signature YAML. `None` selects the shipped RSigma classifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_yaml: Option<String>,
}

/// Request payload for updating schema-to-pipeline bindings and schema aliases.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePipelineRoutingRequest {
    /// Replacement list of schema-to-pipeline bindings.
    pub bindings: Vec<SchemaPipelineBinding>,
    /// Default pipelines for unbound or unknown schemas.
    #[serde(default)]
    pub default_pipelines: Vec<String>,
    /// Schema alias map (`alias -> target`).
    #[serde(default)]
    pub aliases: HashMap<String, String>,
}

/// Request for publishing editable schema signatures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateSchemaClassificationRequest {
    /// YAML document using the RSigma `schemas` format.
    pub schema_yaml: String,
    /// Routing version the editor loaded, used for optimistic concurrency.
    pub expected_version: i64,
}

/// Draft signature YAML and the version of the active pipeline routing bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaClassificationResponse {
    /// Active editable YAML, or the shipped baseline when no custom YAML is saved.
    pub schema_yaml: String,
    /// Shipped platform baseline for schema signatures.
    pub builtin_yaml: String,
    /// Shared routing and classification version.
    pub version: i64,
}

/// Request to preview schema labels for sample log lines.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaClassificationTestRequest {
    /// Draft YAML to compile for this preview.
    pub schema_yaml: String,
    /// Sample JSON, syslog, CEF, or logfmt lines.
    pub sample_logs: Vec<String>,
}

/// Classified sample line returned by a schema preview.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaClassificationTestResult {
    /// Original input line.
    pub line: String,
    /// Detected input format.
    pub detected_format: String,
    /// Classified schema label.
    pub schema: String,
}

/// Combined response returned by `GET /api/v1/pipelines`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelinesListResponse {
    /// Built-in `rsigma` pipelines shipped with the engine.
    pub builtins: Vec<BuiltinPipelineInfo>,
    /// Custom user-defined pipelines persisted in PostgreSQL.
    pub custom: Vec<PipelineSummary>,
    /// Current active schema bindings, default pipelines, and schema aliases.
    pub routing: PipelineRoutingBundle,
}
