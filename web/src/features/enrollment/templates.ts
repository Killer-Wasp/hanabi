import type { ServerIdentity } from '../../api/types';

export type InstallFormat = 'docker' | 'compose' | 'cli';
export type InputSource = 'http' | 'kinesis' | 'file' | 'stdin';

export function getAgentReachabilityHint(input: string): string | null {
  try {
    const hostname = new URL(input).hostname.toLowerCase();
    if (hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]') {
      return 'localhost refers to the agent container itself. Replace this with your server\'s address.';
    }
    return null;
  } catch {
    return 'Enter a complete server URL, for example https://hanabi.example.com.';
  }
}

function shellQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

function composeQuote(value: string): string {
  return `"${value.replaceAll('\\', '\\\\').replaceAll('"', '\\"').replaceAll('$', () => '$$')}"`;
}

export function buildInstallTemplate(options: {
  format: InstallFormat;
  source: InputSource;
  serverUrl: string;
  identity: ServerIdentity;
  token: string;
  agentId: string;
}): string {
  const { format, source, identity, token, agentId } = options;
  const values: Record<string, string> = {
    HANABI_SERVER_URL: options.serverUrl.trim().replace(/\/$/, ''),
    HANABI_ENROLLMENT_TOKEN: token,
    HANABI_SERVER_PUBKEY: identity.server_pubkey,
    HANABI_AGENT_ID: agentId.trim(),
    HANABI_SOURCE: source,
  };
  if (source === 'http') values.HANABI_LISTEN = '0.0.0.0:9090';
  if (source === 'file') { values.HANABI_FILE_PATH = '/logs/input.ndjson'; values.HANABI_FILE_FOLLOW = 'true'; }
  if (source === 'kinesis') { values.HANABI_KINESIS_STREAM = 'logs-stream'; values.AWS_REGION = 'us-east-1'; values.HANABI_CHECKPOINT_FILE = '/var/lib/hanabi/checkpoints.json'; }
  if (format === 'cli') {
    values.HANABI_STATE_FILE = './hanabi-state/agent-creds.json';
    if (source === 'file') values.HANABI_FILE_PATH = './input.ndjson';
    if (source === 'kinesis') values.HANABI_CHECKPOINT_FILE = './hanabi-state/checkpoints.json';
    return `mkdir -p ./hanabi-state\n${Object.entries(values).map(([key, value]) => `${key}=${shellQuote(value)}`).join(' \\\n')} \\\n  hanabi-agent${source === 'stdin' ? ' < ./input.ndjson' : ''}`;
  }

  const volumes = ['hanabi_agent_state:/var/lib/hanabi', ...(source === 'file' ? ['./input.ndjson:/logs/input.ndjson:ro'] : [])];
  if (format === 'compose') return [
    'services:', '  hanabi-agent:', '    image: hanabi-agent', ...(source === 'stdin' ? ['    stdin_open: true'] : []),
    '    environment:', ...Object.entries(values).map(([key, value]) => `      ${key}: ${composeQuote(value)}`),
    '    volumes:', ...volumes.map((volume) => `      - ${composeQuote(volume)}`),
    ...(source === 'http' ? ['    ports:', '      - "9090:9090"'] : []),
    'volumes:', '  hanabi_agent_state:',
  ].join('\n');

  return [
    `docker run --name ${shellQuote(`hanabi-${agentId || 'agent'}`)} ${source === 'stdin' ? '-i' : '-d'}`,
    ...Object.entries(values).map(([key, value]) => `  -e ${shellQuote(`${key}=${value}`)}`),
    ...volumes.map((volume) => `  -v ${shellQuote(volume)}`),
    ...(source === 'http' ? ['  -p 9090:9090'] : []),
    `  hanabi-agent${source === 'stdin' ? ' < ./input.ndjson' : ''}`,
  ].join(' \\\n');
}
