import { request } from '../../api/client';
import type {
  CoveragePreset,
  CoverageResponse,
  PipelineRouting,
  PipelineSummary,
  PipelineValidation,
  PipelinesList,
  SchemaPipelineBinding,
  Severity,
  SinkSummary,
  SinkTest,
  SinkType,
} from './types';

export const workbenchApi = {
  pipelines: (signal?: AbortSignal) => request<PipelinesList>('/pipelines', { signal }),
  validatePipeline: (yaml_content: string) => request<PipelineValidation>('/pipelines/validate', {
    method: 'POST', body: { yaml_content },
  }),
  createPipeline: (yaml_content: string, description: string) => request<PipelineSummary>('/pipelines', {
    method: 'POST', body: { yaml_content, description, enabled: true },
  }),
  updatePipeline: (id: string, body: { yaml_content?: string; description?: string; enabled?: boolean }) =>
    request<PipelineSummary>(`/pipelines/${encodeURIComponent(id)}`, { method: 'PUT', body }),
  deletePipeline: (id: string) => request<void>(`/pipelines/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  updateRouting: (body: { bindings: SchemaPipelineBinding[]; default_pipelines: string[]; aliases: Record<string, string> }) =>
    request<PipelineRouting>('/pipelines/routing', { method: 'PUT', body }),
  sinks: (signal?: AbortSignal) => request<SinkSummary[]>('/sinks', { signal }),
  createSink: (body: { name: string; sink_type: SinkType; endpoint_url: string; auth_header: string; min_severity: Severity; enabled: boolean }) =>
    request<SinkSummary>('/sinks', { method: 'POST', body }),
  updateSink: (id: string, body: { name?: string; sink_type?: SinkType; endpoint_url?: string; auth_header?: string; min_severity?: Severity; enabled?: boolean }) =>
    request<SinkSummary>(`/sinks/${encodeURIComponent(id)}`, { method: 'PUT', body }),
  deleteSink: (id: string) => request<void>(`/sinks/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  testSink: (id: string) => request<SinkTest>(`/sinks/${encodeURIComponent(id)}/test`, { method: 'POST' }),
  coverage: (preset: CoveragePreset, signal?: AbortSignal) => {
    const query = new URLSearchParams({ preset });
    return request<CoverageResponse>(`/coverage?${query}`, { signal });
  },
};
