import { describe, expect, it } from 'vitest';
import { buildInstallTemplate, getAgentReachabilityHint } from './templates';

const shared = {
  serverUrl: 'https://hanabi.example.test/',
  identity: { server_id: 'test-server', server_pubkey: 'public-key' },
  token: "hanabi_enroll_a'$b",
  agentId: 'edge-01',
};

describe('agent install templates', () => {
  it('persists credentials for CLI sources and selects local input paths', () => {
    const file = buildInstallTemplate({ ...shared, source: 'file', format: 'cli' });
    expect(file).toContain("HANABI_STATE_FILE='./hanabi-state/agent-creds.json'");
    expect(file).toContain("HANABI_FILE_PATH='./input.ndjson'");
    const kinesis = buildInstallTemplate({ ...shared, source: 'kinesis', format: 'cli' });
    expect(kinesis).toContain("HANABI_CHECKPOINT_FILE='./hanabi-state/checkpoints.json'");
    expect(kinesis).toContain('hanabi-agent');
  });

  it('escapes shell values and protects dollar signs in Compose interpolation', () => {
    const docker = buildInstallTemplate({ ...shared, source: 'http', format: 'docker' });
    expect(docker).toContain("HANABI_ENROLLMENT_TOKEN=hanabi_enroll_a'\\''$b");
    const compose = buildInstallTemplate({ ...shared, source: 'http', format: 'compose' });
    expect(compose).toContain('HANABI_ENROLLMENT_TOKEN: "hanabi_enroll_a\'$$b"');
    expect(compose).toContain('HANABI_SERVER_PUBKEY: "public-key"');
  });

  it('warns for loopback and invalid URLs without throwing', () => {
    expect(getAgentReachabilityHint('http://localhost:8080')).toContain('agent container');
    expect(getAgentReachabilityHint('http://127.0.0.1:8080')).toContain('agent container');
    expect(getAgentReachabilityHint('http://[::1]:8080')).toContain('agent container');
    expect(getAgentReachabilityHint('http://')).toContain('complete server URL');
    expect(getAgentReachabilityHint('https://hanabi.example.test')).toBeNull();
  });
});
