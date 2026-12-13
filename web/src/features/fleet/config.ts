import type { AgentConfig, AgentConfigPatch, AgentConfigOverrides } from '../../api/types';

export const configFields: Array<{
  key: keyof AgentConfig;
  label: string;
  min?: number;
  max?: number;
  hint?: string;
}> = [
  { key: 'sync_interval_secs', label: 'Sync interval', min: 5, max: 3600, hint: 'Seconds' },
  { key: 'heartbeat_interval_secs', label: 'Heartbeat interval', min: 5, max: 300, hint: 'Seconds' },
  { key: 'batch_size', label: 'Batch size', min: 1, max: 5000, hint: 'Alerts per batch' },
  { key: 'flush_interval_ms', label: 'Flush interval', min: 100, max: 60000, hint: 'Milliseconds' },
  { key: 'buffer_cap', label: 'Buffer capacity', min: 100, max: 500000, hint: 'Alerts' },
  { key: 'sample_tap_cap_per_schema', label: 'Samples per schema', min: 1, max: 100, hint: 'Events' },
  { key: 'enable_correlation', label: 'Correlation rules', hint: 'Evaluate on the agent' },
  { key: 'sample_tap_enabled', label: 'Live sample tap', hint: 'Capture bounded samples' },
];

export function getConfigPatch(overrides: AgentConfigOverrides, values: AgentConfig, inherited: Record<keyof AgentConfig, boolean>): AgentConfigPatch {
  const patch: AgentConfigPatch = {};
  for (const field of configFields) {
    const key = field.key;
    if (inherited[key]) {
      if (key in overrides) patch[key] = null;
    } else if (!(key in overrides) || overrides[key] !== values[key]) {
      patch[key] = values[key] as never;
    }
  }
  return patch;
}

export function formatUptime(seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (days) return `${days}d ${hours}h`;
  if (hours) return `${hours}h ${minutes}m`;
  return `${minutes}m`;
}

export function parseHealth(agent: { events_total: number; parse_errors: number }): number {
  if (agent.events_total <= 0) return 100;
  return Math.max(0, 100 * (agent.events_total - agent.parse_errors) / agent.events_total);
}

export function tokenState(token: { revoked_at: string | null; expires_at: string | null; max_uses: number | null; used_count: number }): string {
  if (token.revoked_at) return 'Revoked';
  if (token.expires_at && Date.parse(token.expires_at) <= Date.now()) return 'Expired';
  if (token.max_uses !== null && token.used_count >= token.max_uses) return 'Exhausted';
  return 'Active';
}
