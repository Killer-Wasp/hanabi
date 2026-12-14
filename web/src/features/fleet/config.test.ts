import { describe, expect, it } from 'vitest';
import type { AgentConfig, AgentConfigOverrides } from '../../api/types';
import { configFields, getConfigPatch, tokenState } from './config';

const config: AgentConfig = {
  sync_interval_secs: 30,
  heartbeat_interval_secs: 15,
  batch_size: 100,
  flush_interval_ms: 500,
  buffer_cap: 1000,
  sample_tap_cap_per_schema: 10,
  enable_correlation: true,
  sample_tap_enabled: false,
};

describe('agent configuration changes', () => {
  it('sends null for an inherited value and keeps false as a custom setting', () => {
    const inherited = Object.fromEntries(configFields.map(({ key }) => [key, true])) as Record<keyof AgentConfig, boolean>;
    inherited.sample_tap_enabled = false;
    const overrides: AgentConfigOverrides = { sample_tap_enabled: false, batch_size: 25 };
    const patch = getConfigPatch(overrides, { ...config, batch_size: 25 }, inherited);
    expect(patch).toEqual({ batch_size: null });

    inherited.sample_tap_enabled = false;
    expect(getConfigPatch({ sample_tap_enabled: true }, config, inherited)).toEqual({ sample_tap_enabled: false });
  });
});

describe('enrollment token state', () => {
  it('gives revoked tokens precedence over expiry and use limits', () => {
    expect(tokenState({ revoked_at: '2026-01-01T00:00:00Z', expires_at: '2020-01-01T00:00:00Z', max_uses: 1, used_count: 1 })).toBe('Revoked');
  });

  it('marks expired and exhausted tokens before active tokens', () => {
    expect(tokenState({ revoked_at: null, expires_at: '2020-01-01T00:00:00Z', max_uses: 3, used_count: 1 })).toBe('Expired');
    expect(tokenState({ revoked_at: null, expires_at: null, max_uses: 3, used_count: 3 })).toBe('Exhausted');
    expect(tokenState({ revoked_at: null, expires_at: null, max_uses: null, used_count: 4 })).toBe('Active');
  });
});
