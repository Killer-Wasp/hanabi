export interface DashboardUser {
  id: string;
  email: string;
  display_name: string;
}

export type AgentStatus = 'online' | 'degraded' | 'stale' | 'offline' | 'revoked';
export type ReportedStatus = 'healthy' | 'degraded' | 'offline';

export interface AgentConfig {
  sync_interval_secs: number;
  heartbeat_interval_secs: number;
  batch_size: number;
  flush_interval_ms: number;
  buffer_cap: number;
  sample_tap_cap_per_schema: number;
  enable_correlation: boolean;
  sample_tap_enabled: boolean;
}

export type AgentConfigOverrides = Partial<AgentConfig>;
export type AgentConfigPatch = { [K in keyof AgentConfig]?: AgentConfig[K] | null };

export interface AgentSummary {
  agent_id: string;
  source_type: string;
  binary_version: string;
  uptime_secs: number;
  reported_status: ReportedStatus;
  status: AgentStatus;
  effective_config: AgentConfig;
  config_overrides: AgentConfigOverrides;
  has_overrides: boolean;
  config_version: string;
  acked_config_version: string;
  eps: number;
  alerts_per_min: number;
  events_total: number;
  alerts_total: number;
  dropped_alerts: number;
  parse_errors: number;
  format_counts: Record<string, number>;
  schema_counts: Record<string, number>;
  schema_parse_errors: Record<string, number>;
  schema_eps: Record<string, number>;
  schema_fields: Record<string, string[]>;
  discovered_sources: AgentDiscoveredSource[];
  rule_version: string;
  last_error: string | null;
  enrolled_at: string;
  revoked_at: string | null;
  last_heartbeat_at: string;
}

export interface AgentDiscoveredSource {
  schema: string;
  format: string;
  events: number;
  parse_errors: number;
  fields: string[];
}

export interface AgentStatusEvent extends AgentSummary {}

export interface EnrollmentToken {
  id: string;
  name: string;
  max_uses: number | null;
  used_count: number;
  expires_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface CreatedEnrollmentToken {
  id: string;
  name: string;
  token: string;
  max_uses: number | null;
  expires_at: string | null;
  created_at: string;
}

export interface CreateEnrollmentTokenRequest {
  name: string;
  max_uses: number | null;
  expires_in_secs: number | null;
}

export interface ServerIdentity {
  server_id: string;
  server_pubkey: string;
}

export interface GlobalSettings {
  config: AgentConfig;
  version: number;
  updated_at: string;
}

export interface DiscoveredSource {
  schema: string;
  format: string;
  source_types: string[];
  agent_ids: string[];
  hosts: string[];
  vendor: string | null;
  product: string | null;
  events_total: number;
  parse_errors: number;
  parse_success_rate: number;
  live_eps: number;
  status: string;
  alert_count_24h: number;
  cluster_count_24h: number;
  active_rules: Array<{ id: string; sigma_id: string; title: string; level: string; pack_name: string }>;
  drift_warnings: Array<{ message: string }>;
}

export interface SourcesInventory {
  sources: DiscoveredSource[];
  top_sources_by_alerts: Array<{
    schema: string;
    format: string;
    alert_count_24h: number;
    cluster_count_24h: number;
    critical_count: number;
    high_count: number;
    medium_count: number;
  }>;
  total_live_eps: number;
  overall_parse_health_pct: number;
}

export interface LiveSample {
  agent_id: string;
  sample: {
    schema: string;
    format: string;
    raw_line: string;
    decoded_json: unknown;
    matched_rule_titles: string[];
    matched_fields: unknown;
    captured_at: string;
  };
}

export interface LiveSamples {
  samples: LiveSample[];
  tap_enabled_agents: string[];
}

export interface SchemaClassificationConfig {
  schema_yaml: string;
  builtin_yaml: string;
  version: number;
}

export interface SchemaClassificationResult {
  line: string;
  detected_format: string;
  schema: string;
}
