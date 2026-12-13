import { ButtonLink } from '../../app/ButtonLink';
import { useEffect, useMemo, useState } from 'react';
import {
  Alert, Badge, Box, Button, Card, Drawer, Group, Modal, NumberInput,
  Progress, SimpleGrid, Skeleton, Stack, Switch, Text, TextInput,
  ThemeIcon, Title,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { IconAlertTriangle, IconAdjustments, IconCheck, IconRefresh, IconServer, IconTrash, IconX } from '@tabler/icons-react';
import { getRouteApi, Link } from '@tanstack/react-router';
import { api } from '../../api/client';
import type { AgentConfig, AgentConfigOverrides, AgentSummary } from '../../api/types';
import { SampleDrawer, type SampleFilter } from '../sources/SampleDrawer';
import { useFleet } from './FleetContext';
import { configFields, formatUptime, getConfigPatch, parseHealth } from './config';

const statusColor: Record<string, string> = { online: 'green', degraded: 'orange', stale: 'yellow', offline: 'gray', revoked: 'red' };
const fmt = (value: number) => Number.isFinite(value) ? value.toLocaleString() : '0';

function AgentCard({ agent, onEdit, onRefresh, onSamples, recentRates }: { recentRates: number[]; agent: AgentSummary; onEdit: (agent: AgentSummary) => void; onRefresh: () => void; onSamples: () => void }) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [removeOpened, remove] = useDisclosure(false);
  const [revokeOpened, revoke] = useDisclosure(false);
  const health = parseHealth(agent);
  const formats = Object.entries(agent.format_counts).sort((a, b) => b[1] - a[1]);
  const schemas = Object.entries(agent.schema_counts).sort((a, b) => b[1] - a[1]);
  const totalFormats = formats.reduce((sum, [, value]) => sum + value, 0) || 1;
  const canDelete = agent.status === 'offline' || agent.status === 'revoked';

  async function runAction(action: () => Promise<unknown>, success: string) {
    setBusy(true);
    setMessage('');
    try {
      await action();
      setMessage(success);
      onRefresh();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : 'The action could not be completed.');
    } finally {
      setBusy(false);
    }
  }

  return <Card className="agent-card" padding="md">
    <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
      <Stack gap={6}>
        <Group gap="xs"><Text className="mono" fw={700}>{agent.agent_id}</Text><Badge color={statusColor[agent.status] ?? 'gray'} variant="light">{agent.status}</Badge>{agent.has_overrides && <Badge color="blue" variant="light">Overridden</Badge>}</Group>
        <Group gap={6} className="meta-tags">{[
          ['source', agent.source_type], ['target', agent.config_version], ['acknowledged', agent.acked_config_version || 'pending'], ['uptime', formatUptime(agent.uptime_secs)], ['binary', agent.binary_version],
        ].map(([label, value]) => <Badge key={label} variant="outline" color="gray">{label} · {value}</Badge>)}</Group>
      </Stack>
      <Group gap="xs">
        <Switch size="sm" label="Sample tap" checked={agent.effective_config.sample_tap_enabled} disabled={busy || agent.status === 'revoked'} onChange={(event) => void runAction(() => api.sampleTap(agent.agent_id, event.currentTarget.checked), 'Sample tap updated.')} />
        <Button size="xs" variant="default" onClick={onSamples}>View samples</Button>
        <Button size="xs" variant="default" leftSection={<IconAdjustments size={14} />} onClick={() => onEdit(agent)}>Overrides</Button>
        {agent.status !== 'revoked' && <Button size="xs" color="red" variant="light" disabled={busy} onClick={revoke.open}>Revoke</Button>}
        {canDelete && <Button size="xs" color="red" variant="subtle" leftSection={<IconTrash size={14} />} disabled={busy} onClick={remove.open}>Delete</Button>}
      </Group>
    </Group>

    <SimpleGrid cols={{ base: 2, sm: 5 }} spacing="sm" className="agent-metrics" mt="md">
      <Metric label="Live EPS" value={fmt(agent.eps)} />
      <Metric label="Parse health" value={`${health.toFixed(2)}%`} />
      <Metric label="Rules" value={agent.rule_version || '—'} mono />
      <Metric label="Dropped" value={fmt(agent.dropped_alerts)} danger={agent.dropped_alerts > 0} />
      <Metric label="Events processed" value={fmt(agent.events_total)} />
    </SimpleGrid>

    {recentRates.length > 1 && (
      <Stack gap={4} mt="md">
        <Text size="xs" c="dimmed">Recent throughput · last {recentRates.length} observed heartbeats</Text>
        <Group gap={3} h={28} align="end" wrap="nowrap">
          {recentRates.map((rate, index) => (
            <Box
              key={index}
              flex={1}
              bg="blue.6"
              h={Math.max(2, (rate / Math.max(1, ...recentRates)) * 28)}
              title={`${fmt(rate)} EPS`}
            />
          ))}
        </Group>
      </Stack>
    )}
    <Stack gap={7} mt="md">
      <Group justify="space-between" gap="md"><Text size="xs" c="dimmed">Formats</Text><Text size="xs" c="dimmed" className="truncate">Schemas: {schemas.map(([key]) => key).join(', ') || 'No data reported'}</Text></Group>
      {formats.length ? <Progress.Root size="sm" radius="sm">{formats.map(([label, value], index) => <Progress.Section key={label} value={value / totalFormats * 100} color={['blue', 'teal', 'orange', 'violet', 'gray'][index % 5]} aria-label={`${label} ${Math.round(value / totalFormats * 100)}%`} />)}</Progress.Root> : <Text size="xs" c="dimmed">No format data reported yet</Text>}
      {!!formats.length && <Text size="xs" c="dimmed">{formats.map(([label, value]) => `${label} ${Math.round(value / totalFormats * 100)}%`).join(' · ')}</Text>}
    </Stack>
    {agent.last_error && <Alert mt="md" color="red" icon={<IconAlertTriangle size={16} />} title="Agent reported an error">{agent.last_error}</Alert>}
    {!!message && <Text size="xs" c={message.includes('updated') ? 'teal' : 'red'} mt="xs" role="status">{message}</Text>}

    <Modal opened={revokeOpened} onClose={revoke.close} title="Revoke agent credential" centered>
      <Stack><Text>Revoking <b>{agent.agent_id}</b> immediately prevents it from sending more telemetry.</Text><Group justify="flex-end"><Button variant="default" onClick={revoke.close}>Cancel</Button><Button color="red" loading={busy} onClick={() => void runAction(async () => { await api.revokeAgent(agent.agent_id); revoke.close(); }, 'Agent revoked.')}>Revoke agent</Button></Group></Stack>
    </Modal>
    <Modal opened={removeOpened} onClose={remove.close} title="Delete agent record" centered>
      <Stack><Text>Delete the record for <b>{agent.agent_id}</b>? It can be enrolled again later.</Text><Group justify="flex-end"><Button variant="default" onClick={remove.close}>Cancel</Button><Button color="red" loading={busy} onClick={() => void runAction(async () => { await api.deleteAgent(agent.agent_id); remove.close(); }, 'Agent deleted.')}>Delete agent</Button></Group></Stack>
    </Modal>
  </Card>;
}

function Metric({ label, value, mono = false, danger = false }: { label: string; value: string; mono?: boolean; danger?: boolean }) {
  return <Stack gap={2} className="metric-box"><Text size="xs" c="dimmed">{label}</Text><Text fw={700} className={mono ? 'mono' : undefined} c={danger ? 'red' : undefined} truncate>{value}</Text></Stack>;
}

export function FleetPage() {
  const { agents, throughput, loading, error, refresh } = useFleet();
  const { agent: agentId } = getRouteApi('/authenticated/fleet').useSearch();
  const [sampleFilter, setSampleFilter] = useState<SampleFilter | null>(null);
  const [global, setGlobal] = useState<AgentConfig | null>(null);
  const [editing, setEditing] = useState<AgentSummary | null>(null);
  const [overrides, setOverrides] = useState<AgentConfigOverrides>({});
  const [values, setValues] = useState<AgentConfig | null>(null);
  const [inherited, setInherited] = useState<Record<keyof AgentConfig, boolean>>({} as Record<keyof AgentConfig, boolean>);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState('');
  const [notice, setNotice] = useState('');
  const [filter, setFilter] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [drawerOpened, drawer] = useDisclosure(false);

  useEffect(() => { void api.globalSettings().then((settings) => setGlobal(settings.config)).catch(() => undefined); }, []);
  useEffect(() => {
    if (!agentId) return;
    const found = agents.find((agent) => agent.agent_id === agentId);
    if (found) {
      setQuery(found.agent_id);
      document.getElementById(`agent-${found.agent_id}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  }, [agents, agentId]);

  const shown = useMemo(() => agents.filter((agent) => (!filter || agent.status === filter) && agent.agent_id.toLowerCase().includes(query.toLowerCase())), [agents, filter, query]);
  const counts = useMemo(() => agents.reduce((result, agent) => ({ ...result, [agent.status]: (result[agent.status] ?? 0) + 1 }), {} as Record<string, number>), [agents]);

  function openOverrides(agent: AgentSummary) {
    setEditing(agent);
    setOverrides(agent.config_overrides);
    setValues({ ...agent.effective_config });
    setInherited(Object.fromEntries(configFields.map(({ key }) => [key, !(key in agent.config_overrides)])) as Record<keyof AgentConfig, boolean>);
    setFormError('');
    drawer.open();
  }

  async function saveOverrides() {
    if (!editing || !values) return;
    const patch = getConfigPatch(overrides, values, inherited);
    if (Object.keys(patch).length === 0) { drawer.close(); return; }
    setSaving(true);
    setFormError('');
    try {
      await api.updateAgentConfig(editing.agent_id, patch);
      setNotice(`Settings saved for ${editing.agent_id}.`);
      drawer.close();
      await refresh();
    } catch (reason) {
      setFormError(reason instanceof Error ? reason.message : 'Settings could not be saved.');
    } finally {
      setSaving(false);
    }
  }

  return <>
    <Group justify="space-between" align="flex-start" className="page-heading">
      <div><Title order={2}>Connected Agent Fleet</Title><Text c="dimmed" size="sm">Mutually authenticated hanabi-agent instances · live-refreshed config and on-demand sample tap</Text></div>
      <Group><Button component={Link} to="/settings" variant="default">Global Agent Defaults</Button><ButtonLink to="/enrollment" search={{ mint: '1' }}>Enroll Agent</ButtonLink></Group>
    </Group>
    <SimpleGrid cols={{ base: 2, sm: 3, md: 5 }} spacing="sm" mb="md">
      {['online', 'degraded', 'stale', 'offline', 'revoked'].map((status) => <Card key={status} p="sm" className="status-summary" onClick={() => setFilter(filter === status ? null : status)} data-active={filter === status} role="button" tabIndex={0} onKeyDown={(event) => { if (event.key === 'Enter') setFilter(filter === status ? null : status); }}><Text size="xs" tt="uppercase" fw={700} c="dimmed">{status}</Text><Group gap="xs"><Badge color={statusColor[status]} variant="dot">{counts[status] ?? 0}</Badge><Text size="sm">agents</Text></Group></Card>)}
    </SimpleGrid>
    <Group mb="md"><TextInput value={query} onChange={(event) => setQuery(event.currentTarget.value)} placeholder="Filter by agent ID" aria-label="Filter agent fleet" leftSection={<IconServer size={15} />} /><Button variant="default" leftSection={<IconRefresh size={15} />} onClick={() => void refresh()}>Refresh</Button></Group>
    {error && <Alert color="orange" icon={<IconAlertTriangle size={16} />} title="Fleet refresh failed" mb="md">{error} {agents.length > 0 && 'Showing the last successful snapshot.'}</Alert>}
    {!!notice && <Alert color="teal" icon={<IconCheck size={16} />} mb="md" withCloseButton onClose={() => setNotice('')}>{notice}</Alert>}
    {loading && !agents.length ? <SimpleGrid cols={{ base: 1, md: 2 }}>{[1, 2, 3, 4].map((item) => <Skeleton key={item} height={250} radius="md" />)}</SimpleGrid> : shown.length ? <div className="agents-grid">{shown.map((agent) => <div id={`agent-${agent.agent_id}`} key={agent.agent_id}><AgentCard agent={agent} recentRates={(throughput.get(agent.agent_id) ?? []).map(({ eps }) => eps)} onSamples={() => setSampleFilter({ agent_id: agent.agent_id })} onEdit={openOverrides} onRefresh={() => void refresh()} /></div>)}</div> : <Card p="xl" ta="center"><ThemeIcon color="gray" variant="light" size={44} mx="auto"><IconServer /></ThemeIcon><Title order={4} mt="sm">{agents.length ? 'No agents match this filter' : 'No agents enrolled yet'}</Title><Text c="dimmed" mt="xs">{agents.length ? 'Change the status or agent name filter.' : 'Create an enrollment token to connect your first hanabi-agent.'}</Text><ButtonLink mt="md" w="fit-content" mx="auto" to="/enrollment" search={{ mint: '1' }}>Open Enrollment</ButtonLink></Card>}

    <SampleDrawer filter={sampleFilter} onClose={() => setSampleFilter(null)} />
    <Drawer opened={drawerOpened} onClose={drawer.close} title={`Overrides · ${editing?.agent_id ?? ''}`} position="right" size="lg">
      {values && <Stack>
        <Text size="sm" c="dimmed">Choose which values this agent inherits from global defaults.</Text>
        {formError && <Alert color="red" icon={<IconX size={16} />}>{formError}</Alert>}
        {configFields.map(({ key, label, min, max, hint }) => {
          const value = values[key];
          const inheritedValue = global?.[key] ?? value;
          const customValue = inherited[key];
          return <Card key={key} padding="sm" withBorder={false} className="override-row">
            <Group justify="space-between" align="flex-start"><div><Text size="sm" fw={600}>{label}</Text><Text size="xs" c="dimmed">{hint} · Global: {String(inheritedValue)}</Text></div><Switch label="Custom" checked={!customValue} onChange={(event) => setInherited({ ...inherited, [key]: !event.currentTarget.checked })} /></Group>
            {typeof value === 'boolean' ? <Switch mt="sm" label={value ? 'Enabled' : 'Disabled'} checked={value} disabled={customValue} onChange={(event) => setValues({ ...values, [key]: event.currentTarget.checked })} /> : <NumberInput mt="sm" value={value} min={min} max={max} disabled={customValue} onChange={(next) => { if (typeof next === 'number') setValues({ ...values, [key]: next }); }} />}
          </Card>;
        })}
        <Group justify="flex-end" mt="md"><Button variant="default" onClick={drawer.close}>Cancel</Button><Button loading={saving} onClick={() => void saveOverrides()}>Save overrides</Button></Group>
      </Stack>}
    </Drawer>
  </>;
}
