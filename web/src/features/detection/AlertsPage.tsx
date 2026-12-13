import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert, Badge, Button, Card, Code, Divider, Group, Modal, Select,
  Skeleton, Stack, Table, Text, Textarea, TextInput, Title,
} from '@mantine/core';
import { IconAlertTriangle, IconCheck, IconRefresh, IconShieldPlus, IconX } from '@tabler/icons-react';
import { detectionApi, type ClusterDetail, type ClusterStatus, type ClusterSummary, type SuppressionDraft } from './api';

const statuses: { value: ClusterStatus; label: string }[] = [
  { value: 'open', label: 'Open' },
  { value: 'investigating', label: 'Investigating' },
  { value: 'true_positive', label: 'True positive' },
  { value: 'false_positive', label: 'False positive' },
  { value: 'benign', label: 'Benign' },
];
const statusColors: Record<ClusterStatus, string> = { open: 'orange', investigating: 'blue', true_positive: 'red', false_positive: 'gray', benign: 'teal' };
const severityColors: Record<string, string> = { critical: 'red', high: 'orange', medium: 'yellow', low: 'blue', informational: 'gray' };
const pretty = (value: string) => value.replaceAll('_', ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());
const displayJson = (value: unknown) => JSON.stringify(value ?? {}, null, 2);

export function AlertsPage() {
  const [clusters, setClusters] = useState<ClusterSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [query, setQuery] = useState('');
  const [status, setStatus] = useState<string | null>(null);
  const [severity, setSeverity] = useState<string | null>(null);
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<ClusterSummary | null>(null);
  const [detail, setDetail] = useState<ClusterDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [note, setNote] = useState('');
  const [saving, setSaving] = useState(false);
  const [draft, setDraft] = useState<SuppressionDraft | null>(null);
  const [draftOpen, setDraftOpen] = useState(false);
  const [draftError, setDraftError] = useState('');
  const [notice, setNotice] = useState('');
  const requestVersion = useRef(0);

  const refresh = useCallback(async () => {
    const version = ++requestVersion.current;
    try {
      const result = await detectionApi.clusters({ status: status ?? undefined, severity: severity ?? undefined, q: query.trim() || undefined, limit: 50, offset: page * 50 });
      if (version !== requestVersion.current) return;
      setClusters(result.items);
      setTotal(result.total);
      setError('');
    } catch (reason) {
      if (version === requestVersion.current) setError(reason instanceof Error ? reason.message : 'Alert clusters could not be loaded.');
    } finally {
      if (version === requestVersion.current) setLoading(false);
    }
  }, [page, query, severity, status]);

  useEffect(() => {
    setLoading(true);
    void refresh();
    let pollTimer: number | undefined;
    let refreshTimer: number | undefined;
    const startPolling = () => { if (pollTimer === undefined) pollTimer = window.setInterval(() => void refresh(), 10_000); };
    if (typeof EventSource === 'undefined') startPolling();
    else {
      const stream = new EventSource('/api/v1/stream/events', { withCredentials: true });
      stream.addEventListener('alert_cluster', () => {
        if (refreshTimer === undefined) refreshTimer = window.setTimeout(() => { refreshTimer = undefined; void refresh(); }, 1_000);
      });
      stream.onerror = startPolling;
      return () => { stream.close(); if (pollTimer !== undefined) window.clearInterval(pollTimer); if (refreshTimer !== undefined) window.clearTimeout(refreshTimer); };
    }
    return () => { if (pollTimer !== undefined) window.clearInterval(pollTimer); if (refreshTimer !== undefined) window.clearTimeout(refreshTimer); };
  }, [refresh]);

  useEffect(() => { setPage(0); }, [query, severity, status]);

  const counts = useMemo(() => clusters.reduce((result, cluster) => {
    result[cluster.status] = (result[cluster.status] ?? 0) + 1;
    return result;
  }, {} as Partial<Record<ClusterStatus, number>>), [clusters]);

  async function openCluster(cluster: ClusterSummary) {
    setSelected(cluster);
    setDetail(null);
    setDetailLoading(true);
    setNote(cluster.disposition_note);
    try {
      const result = await detectionApi.cluster(cluster.id);
      setDetail(result);
      setNote(result.cluster.disposition_note);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Alert detail could not be loaded.');
    } finally { setDetailLoading(false); }
  }

  async function updateStatus(nextStatus: ClusterStatus) {
    if (!detail) return;
    setSaving(true);
    try {
      const updated = await detectionApi.disposition(detail.cluster.id, nextStatus, note);
      setDetail({ ...detail, cluster: updated });
      setNotice(`Cluster marked ${pretty(updated.status).toLowerCase()}.`);
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Triage update failed.');
    } finally { setSaving(false); }
  }

  async function makeDraft() {
    if (!detail) return;
    setSaving(true);
    setDraftError('');
    try {
      setDraft(await detectionApi.suppressionDraft(detail.cluster.id));
      setDraftOpen(true);
    } catch (reason) {
      setDraftError(reason instanceof Error ? reason.message : 'Suppression draft could not be generated.');
    } finally { setSaving(false); }
  }

  async function createPolicy() {
    if (!draft) return;
    setSaving(true);
    setDraftError('');
    try {
      const created = await detectionApi.createPolicy(draft.yaml_content);
      setNotice(`Suppression policy “${created.title}” created and enabled.`);
      setDraftOpen(false);
      setDetail(null);
      setSelected(null);
    } catch (reason) {
      setDraftError(reason instanceof Error ? reason.message : 'Suppression policy could not be created.');
    } finally { setSaving(false); }
  }

  return <>
    <Group justify="space-between" align="flex-start" className="page-heading">
      <div><Title order={2}>Live Alerts &amp; Triage</Title><Text c="dimmed" size="sm">Investigate clustered Sigma detections and record analyst dispositions.</Text></div>
      <Button variant="default" leftSection={<IconRefresh size={15} />} onClick={() => { setLoading(true); void refresh(); }}>Refresh</Button>
    </Group>

    <Group gap="xs" mb="md" wrap="wrap">
      {statuses.map((item) => <Badge key={item.value} variant={status === item.value ? 'filled' : 'light'} color={statusColors[item.value]} style={{ cursor: 'pointer' }} onClick={() => setStatus(status === item.value ? null : item.value)}>{item.label} · {counts[item.value] ?? 0}</Badge>)}
      <Text size="xs" c="dimmed" ml="auto">{total.toLocaleString()} matching clusters</Text>
    </Group>
    <Group mb="md" grow>
      <TextInput value={query} onChange={(event) => setQuery(event.currentTarget.value)} placeholder="Search rule, entity, or agent" aria-label="Search alerts" leftSection={<IconAlertTriangle size={15} />} />
      <Select value={severity} onChange={setSeverity} clearable placeholder="All severities" aria-label="Filter by severity" data={['critical', 'high', 'medium', 'low', 'informational'].map((item) => ({ value: item, label: pretty(item) }))} />
    </Group>
    {notice && <Alert color="teal" icon={<IconCheck size={15} />} withCloseButton onClose={() => setNotice('')} mb="md">{notice}</Alert>}
    {error && <Alert color="red" icon={<IconX size={15} />} title="Alert operation failed" withCloseButton onClose={() => setError('')} mb="md">{error} <Button size="compact-xs" variant="light" ml="xs" onClick={() => void refresh()}>Retry</Button></Alert>}
    <Card padding={0} className="table-card">
      <Table.ScrollContainer minWidth={850}><Table highlightOnHover><Table.Thead><Table.Tr><Table.Th>Severity / rule</Table.Th><Table.Th>Entity</Table.Th><Table.Th>Hits</Table.Th><Table.Th>Latest</Table.Th><Table.Th>Status</Table.Th><Table.Th>Format / schema</Table.Th></Table.Tr></Table.Thead>
        <Table.Tbody>
          {clusters.map((cluster) => <Table.Tr key={cluster.id} onClick={() => void openCluster(cluster)} style={{ cursor: 'pointer' }} tabIndex={0} onKeyDown={(event) => { if (event.key === 'Enter') void openCluster(cluster); }}>
            <Table.Td><Group gap="xs" wrap="nowrap"><Badge color={severityColors[cluster.severity.toLowerCase()] ?? 'gray'} variant="light">{cluster.severity}</Badge><Text fw={600}>{cluster.rule_title}</Text></Group><Text size="xs" c="dimmed" className="mono">{cluster.rule_id}</Text></Table.Td>
            <Table.Td className="mono">{cluster.entity_key}</Table.Td><Table.Td fw={700}>{cluster.hit_count.toLocaleString()}</Table.Td><Table.Td>{new Date(cluster.last_seen).toLocaleString()}</Table.Td>
            <Table.Td><Badge color={statusColors[cluster.status]} variant="light">{pretty(cluster.status)}</Badge></Table.Td><Table.Td><Text size="sm">{cluster.detected_format}</Text><Text size="xs" c="dimmed">{cluster.detected_schema}</Text></Table.Td>
          </Table.Tr>)}
          {loading && clusters.length === 0 && <Table.Tr><Table.Td colSpan={6}><Stack py="md">{[1, 2, 3].map((item) => <Skeleton key={item} h={46} />)}</Stack></Table.Td></Table.Tr>}
          {!loading && clusters.length === 0 && <Table.Tr><Table.Td colSpan={6}><Text ta="center" c="dimmed" py="xl">No alert clusters match these filters.</Text></Table.Td></Table.Tr>}
        </Table.Tbody>
      </Table></Table.ScrollContainer>
    </Card>

    <Modal opened={Boolean(selected) && !draftOpen} onClose={() => { setSelected(null); setDetail(null); }} title={detail?.cluster.rule_title ?? 'Alert cluster'} size="xl" centered>
      {detailLoading && <Skeleton h={240} />}
      {detail && <Stack>
        <Group gap="xs"><Badge color={severityColors[detail.cluster.severity.toLowerCase()] ?? 'gray'}>{detail.cluster.severity}</Badge><Badge color={statusColors[detail.cluster.status]} variant="light">{pretty(detail.cluster.status)}</Badge><Text size="sm" c="dimmed">{detail.cluster.hit_count} hits · {detail.cluster.entity_key}</Text></Group>
        <Text size="sm" c="dimmed">{detail.cluster.detected_format} / {detail.cluster.detected_schema} · {detail.alerts.length} recent alert records</Text>
        <Group align="flex-end"><Select label="Disposition" value={detail.cluster.status} onChange={(value) => { if (value) void updateStatus(value as ClusterStatus); }} data={statuses} disabled={saving} /><Button onClick={() => void makeDraft()} loading={saving} leftSection={<IconShieldPlus size={15} />}>Draft suppression</Button></Group>
        <Textarea label="Analyst note" value={note} onChange={(event) => setNote(event.currentTarget.value)} autosize minRows={2} maxRows={5} />
        <Group justify="flex-end"><Button onClick={() => void updateStatus(detail.cluster.status)} loading={saving}>Save note</Button></Group>
        {draftError && <Alert color="red">{draftError}</Alert>}
        <Divider label="Recent events" />
        <Stack gap="sm" mah={340} style={{ overflowY: 'auto' }}>{detail.alerts.map((alert) => <Card key={alert.id} withBorder padding="sm"><Group justify="space-between"><Text size="sm" fw={600}>{alert.agent_id}</Text><Text size="xs" c="dimmed">{new Date(alert.event_ts).toLocaleString()}</Text></Group><Text size="xs" c="dimmed" mt={4}>Matched fields</Text><Code block>{displayJson(alert.matched_fields)}</Code><Text size="xs" c="dimmed" mt="xs">Raw event</Text><Code block>{displayJson(alert.raw_event)}</Code></Card>)}</Stack>
      </Stack>}
    </Modal>

    {total > 50 && <Group justify="space-between" mt="md"><Text size="sm" c="dimmed">Showing {page * 50 + 1}–{Math.min((page + 1) * 50, total)} of {total}</Text><Group><Button variant="default" disabled={page === 0} onClick={() => setPage((value) => value - 1)}>Previous</Button><Button variant="default" disabled={(page + 1) * 50 >= total} onClick={() => setPage((value) => value + 1)}>Next</Button></Group></Group>}

    <Modal opened={draftOpen} onClose={() => setDraftOpen(false)} title="Scoped suppression policy draft" size="lg" centered>
      {draft && <Stack><Text size="sm" c="dimmed">Target: {draft.target_rule_title} · {draft.entity_key}</Text><Textarea label="Sigma filter YAML" value={draft.yaml_content} onChange={(event) => setDraft({ ...draft, yaml_content: event.currentTarget.value })} minRows={14} autosize maxRows={26} styles={{ input: { fontFamily: 'monospace' } }} />{draftError && <Alert color="red">{draftError}</Alert>}<Group justify="space-between"><Button variant="default" onClick={() => setDraftOpen(false)}>Cancel</Button><Button onClick={() => void createPolicy()} loading={saving}>Create enabled policy</Button></Group></Stack>}
    </Modal>
  </>;
}

