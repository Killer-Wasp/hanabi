import type {
  AgentConfigPatch,
  AgentSummary,
  CreatedEnrollmentToken,
  CreateEnrollmentTokenRequest,
  DashboardUser,
  EnrollmentToken,
  GlobalSettings,
  LiveSamples,
  ServerIdentity,
  SchemaClassificationConfig,
  SchemaClassificationResult,
  SourcesInventory,
} from './types';

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

type SessionExpiryHandler = () => void;
let onUnauthorized: SessionExpiryHandler = () => undefined;

export function setSessionExpiryHandler(handler: SessionExpiryHandler): void {
  onUnauthorized = handler;
}

function isMutation(method: string): boolean {
  return method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS';
}

export async function request<T>(
  path: string,
  options: { method?: string; body?: unknown; signal?: AbortSignal } = {},
): Promise<T> {
  const method = options.method ?? 'GET';
  const headers = new Headers({ Accept: 'application/json' });
  if (isMutation(method)) headers.set('X-Hanabi-Dashboard', '1');
  if (options.body !== undefined) headers.set('Content-Type', 'application/json');

  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers,
      credentials: 'same-origin',
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      signal: options.signal,
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error;
    throw new ApiError('Unable to reach the Hanabi server.', 0);
  }

  if (response.status === 401 && path !== '/auth/session' && path !== '/auth/login') {
    if (path === '/auth/password') {
      const sessionResponse = await fetch('/api/v1/auth/session', { credentials: 'same-origin' }).catch(() => null);
      if (sessionResponse?.status === 401) onUnauthorized();
    } else {
      onUnauthorized();
    }
  }
  if (!response.ok) {
    const message = await response.text();
    let detail = message;
    try {
      const parsed: unknown = JSON.parse(message);
      if (parsed !== null && typeof parsed === 'object' && 'error' in parsed) {
        const value = parsed.error;
        if (typeof value === 'string') detail = value;
        else if (value !== null && typeof value === 'object' && 'message' in value) {
          if (typeof value.message === 'string') detail = value.message;
        }
      }
    } catch {
      // Leave plain-text and empty error bodies readable.
    }
    throw new ApiError(detail || `Hanabi server returned ${response.status}.`, response.status);
  }

  if (response.status === 204) return undefined as T;
  const text = await response.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

export const api = {
  session: (signal?: AbortSignal) => request<DashboardUser>('/auth/session', { signal }),
  login: (email: string, password: string) => request<DashboardUser>('/auth/login', { method: 'POST', body: { email, password } }),
  logout: () => request<void>('/auth/logout', { method: 'POST' }),
  updateProfile: (display_name: string) => request<DashboardUser>('/auth/profile', { method: 'PATCH', body: { display_name } }),
  changePassword: (current_password: string, new_password: string) => request<void>('/auth/password', { method: 'PUT', body: { current_password, new_password } }),
  agents: (signal?: AbortSignal) => request<AgentSummary[]>('/agents', { signal }),
  enrollmentTokens: (signal?: AbortSignal) => request<EnrollmentToken[]>('/enrollment-tokens', { signal }),
  createEnrollmentToken: (body: CreateEnrollmentTokenRequest) => request<CreatedEnrollmentToken>('/enrollment-tokens', { method: 'POST', body }),
  deleteEnrollmentToken: (id: string) => request<void>(`/enrollment-tokens/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  serverIdentity: (signal?: AbortSignal) => request<ServerIdentity>('/server/identity', { signal }),
  globalSettings: (signal?: AbortSignal) => request<GlobalSettings>('/agents/settings', { signal }),
  updateGlobalSettings: (body: GlobalSettings['config']) => request<GlobalSettings>('/agents/settings', { method: 'PUT', body }),
  updateAgentConfig: (id: string, body: AgentConfigPatch) => request<AgentSummary>(`/agents/${encodeURIComponent(id)}/config`, { method: 'PATCH', body }),
  sampleTap: (id: string, enabled: boolean, cap_per_schema?: number) => request<AgentSummary>(`/agents/${encodeURIComponent(id)}/sample-tap`, { method: 'POST', body: { enabled, cap_per_schema } }),
  revokeAgent: (id: string) => request<AgentSummary>(`/agents/${encodeURIComponent(id)}/revoke`, { method: 'POST' }),
  deleteAgent: (id: string) => request<void>(`/agents/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  sources: (signal?: AbortSignal) => request<SourcesInventory>('/sources', { signal }),
  schemaClassification: (signal?: AbortSignal) => request<SchemaClassificationConfig>('/sources/classification', { signal }),
  updateSchemaClassification: (schema_yaml: string, expected_version: number) => request<SchemaClassificationConfig>('/sources/classification', { method: 'PUT', body: { schema_yaml, expected_version } }),
  testSchemaClassification: (schema_yaml: string, sample_logs: string[]) => request<SchemaClassificationResult[]>('/sources/classification/test', { method: 'POST', body: { schema_yaml, sample_logs } }),
  samples: (options: { schema?: string; agent_id?: string; limit?: number }, signal?: AbortSignal) => {
    const query = new URLSearchParams();
    if (options.schema) query.set('schema', options.schema);
    if (options.agent_id) query.set('agent_id', options.agent_id);
    query.set('limit', String(options.limit ?? 25));
    return request<LiveSamples>(`/samples?${query.toString()}`, { signal });
  },
};
