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
    /// At least one enabled rule maps to the technique and matching schema telemetry is active.
    ActiveHealthy,
    /// Enabled rules exist, but no active agent is reporting matching log schemas.
    EnabledNoTelemetry,
    /// Only disabled rules map to this technique.
    DisabledOnly,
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

/// Bundle of enabled Sigma rules and deterministic ETag returned to agents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleBundleResponse {
    /// Deterministic SHA-256 ETag of the active rule set.
    pub etag: String,
    /// Enabled Sigma rules in deterministic order.
    pub rules: Vec<RuleBundleItem>,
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
    /// Event counts keyed by format.
    pub format_counts: HashMap<String, u64>,
    /// Event counts keyed by schema.
    pub schema_counts: HashMap<String, u64>,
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
    AlertCluster(ClusterSummary),
    /// Agent status changed (e.g., heartbeat, enrollment, or stale sweep).
    AgentStatus(AgentSummary),
}

fn default_min_severity() -> String {
    "medium".to_string()
}

fn default_true() -> bool {
    true
}
