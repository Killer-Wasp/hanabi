export interface PipelineInfo {
  name: string;
  yaml_content: string;
}

export interface PipelineSummary {
  id: string;
  name: string;
  description: string;
  yaml_content: string;
  priority: number;
  enabled: boolean;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface SchemaPipelineBinding {
  schema: string;
  pipelines: string[];
  logsource_product: string | null;
  logsource_category: string | null;
  logsource_service: string | null;
}

export interface PipelineRouting {
  pipelines: Array<{
    id: string;
    name: string;
    description: string;
    yaml_content: string;
    priority: number;
    version: number;
  }>;
  bindings: SchemaPipelineBinding[];
  default_pipelines: string[];
  aliases: Record<string, string>;
  version: number;
}

export interface PipelinesList {
  builtins: PipelineInfo[];
  custom: PipelineSummary[];
  routing: PipelineRouting;
}

export interface PipelineValidation {
  valid: boolean;
  name: string | null;
  error: string | null;
}

export type SinkType = 'webhook' | 'splunk_hec';
export type Severity = 'informational' | 'low' | 'medium' | 'high' | 'critical';

export interface SinkSummary {
  id: string;
  name: string;
  sink_type: SinkType;
  endpoint_url: string;
  has_auth_header: boolean;
  min_severity: Severity;
  enabled: boolean;
  created_at: string;
}

export interface SinkTest {
  success: boolean;
  status_code: number | null;
  error: string | null;
}

export type CoverageStatus =
  | 'active_healthy'
  | 'partial'
  | 'enabled_no_telemetry'
  | 'data_ready_no_rule'
  | 'disabled_only';

export interface CoverageRule {
  id: string;
  sigma_id: string;
  title: string;
  level: string;
  enabled: boolean;
  logsource_product: string | null;
  logsource_category: string | null;
  logsource_service: string | null;
}

export interface CoverageDriftWarning {
  message: string;
}

export interface CoverageTechnique {
  technique_id: string;
  tactics: string[];
  status: CoverageStatus;
  enabled_rule_count: number;
  total_rule_count: number;
  expected_schemas: string[];
  observed_schemas: string[];
  rules: CoverageRule[];
  alert_count_24h: number;
  weight: number;
  drift_warnings: CoverageDriftWarning[];
}

export interface CoverageTactic {
  tactic: string;
  techniques: CoverageTechnique[];
}

export interface SchemaHealth {
  schema: string;
  events_total: number;
  parse_errors: number;
  parse_success_rate: number;
  live_eps: number;
  active_agents: number;
  observed_fields: string[];
  drift_warnings: CoverageDriftWarning[];
}

export interface CoverageResponse {
  active_agents: number;
  observed_schemas: Record<string, number>;
  tactics: CoverageTactic[];
  techniques: CoverageTechnique[];
  schema_health: SchemaHealth[];
  weighted_coverage_pct: number;
  weight_preset: string;
  overall_parse_health_pct: number;
}

export type CoveragePreset = 'balanced' | 'enterprise_windows' | 'cloud_aws' | 'linux_server' | 'network_edge';
