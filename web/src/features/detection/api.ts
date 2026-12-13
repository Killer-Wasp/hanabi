import { request } from '../../api/client';

export type ClusterStatus = 'open' | 'investigating' | 'true_positive' | 'false_positive' | 'benign';

export interface ClusterSummary {
  id: string;
  cluster_key: string;
  rule_id: string;
  rule_title: string;
  severity: string;
  entity_key: string;
  window_start: string;
  hit_count: number;
  first_seen: string;
  last_seen: string;
  status: ClusterStatus;
  disposition_note: string;
  detected_format: string;
  detected_schema: string;
  updated_at: string;
}

export interface AlertRecord {
  id: string;
  cluster_id: string;
  agent_id: string;
  rule_id: string;
  severity: string;
  entity_key: string;
  detected_format: string;
  detected_schema: string;
  matched_fields: unknown;
  raw_event: unknown;
  event_ts: string;
  ingested_at: string;
}

export interface ClusterDetail { cluster: ClusterSummary; alerts: AlertRecord[] }
export interface ClusterPage { items: ClusterSummary[]; total: number; limit: number; offset: number }

export interface SigmaRule {
  id: string;
  sigma_id: string;
  title: string;
  description: string;
  level: string;
  logsource_product: string | null;
  logsource_category: string | null;
  logsource_service: string | null;
  mitre_tags: string[];
  rule_kind: 'detection' | 'correlation' | 'filter';
  filter_target_rules: string[];
  yaml_content: string;
  enabled: boolean;
  pack_name: string;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface LintDiagnostic {
  rule: string;
  severity: 'error' | 'warning' | string;
  message: string;
  path: string;
  line: number | null;
  column: number | null;
}
export interface LintResult { valid: boolean; diagnostics: LintDiagnostic[] }
export interface RuleTestMatch {
  rule_id: string | null;
  sigma_id: string | null;
  rule_title: string;
  level: string;
  matched_fields: unknown;
  is_correlation: boolean;
  correlation_info?: unknown;
}
export interface RuleTestLogResult {
  line: string;
  detected_format: string;
  detected_schema: string;
  matched: boolean;
  matched_rules: RuleTestMatch[];
  matched_fields: unknown;
  decoded_json: unknown;
  suppressed: boolean;
}
export interface RuleTestResult { results: RuleTestLogResult[] }
export interface SuppressionDraft {
  yaml_content: string;
  target_rule_id: string;
  target_sigma_id: string;
  target_rule_title: string;
  entity_key: string;
}

export const detectionApi = {
  clusters: (params: { status?: string; severity?: string; q?: string; limit?: number; offset?: number; rule_id?: string } = {}) => {
    const query = new URLSearchParams();
    Object.entries(params).forEach(([key, value]) => { if (value !== undefined && value !== '') query.set(key, String(value)); });
    return request<ClusterPage>(`/clusters${query.size ? `?${query.toString()}` : ''}`);
  },
  cluster: (id: string) => request<ClusterDetail>(`/clusters/${encodeURIComponent(id)}`),
  disposition: (id: string, status: ClusterStatus, disposition_note: string) => request<ClusterSummary>(`/clusters/${encodeURIComponent(id)}/disposition`, { method: 'PATCH', body: { status, disposition_note } }),
  suppressionDraft: (id: string) => request<SuppressionDraft>(`/clusters/${encodeURIComponent(id)}/suppression-draft`, { method: 'POST' }),
  rules: (kind?: SigmaRule['rule_kind']) => request<SigmaRule[]>(`/rules${kind ? `?kind=${encodeURIComponent(kind)}` : ''}`),
  createRule: (body: { yaml_content: string; enabled?: boolean; pack_name?: string }) => request<SigmaRule>('/rules', { method: 'POST', body }),
  updateRule: (id: string, body: { yaml_content?: string; enabled?: boolean; pack_name?: string }) => request<SigmaRule>(`/rules/${encodeURIComponent(id)}`, { method: 'PUT', body }),
  deleteRule: (id: string) => request<void>(`/rules/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  lint: (yaml_content: string) => request<LintResult>('/rules/lint', { method: 'POST', body: { yaml_content } }),
  test: (body: { yaml_content?: string; rule_ids?: string[]; sample_logs: string[]; enable_correlation: boolean; include_active_filters: boolean; use_configured_pipelines: boolean }) => request<RuleTestResult>('/rules/test', { method: 'POST', body }),
  policies: () => request<SigmaRule[]>('/policies'),
  createPolicy: (yaml_content: string, enabled = true) => request<SigmaRule>('/policies', { method: 'POST', body: { yaml_content, enabled, pack_name: 'suppression' } }),
};

