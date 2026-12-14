import { Link } from '@tanstack/react-router';
import { useEffect, useState } from 'react';
import { Alert, Button, Card, Group, SimpleGrid, Stack, Text, Title, Badge } from '@mantine/core';
import { IconActivity, IconAlertTriangle, IconDatabase, IconKey, IconServer } from '@tabler/icons-react';
import { api, request } from '../../api/client';
import type { SourcesInventory } from '../../api/types';
import { useFleet } from '../fleet/FleetContext';

export function OverviewPage() {
  const { agents, error: fleetError } = useFleet();
  const [inventory, setInventory] = useState<SourcesInventory | null>(null);
  const [openAlerts, setOpenAlerts] = useState<number | null>(null);
  const [alertError, setAlertError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    void api.sources(controller.signal).then(setInventory).catch(() => undefined);
    let pendingRefresh: number | undefined;
    let refreshing = false;

    async function refreshAlerts() {
      if (refreshing) return;
      refreshing = true;
      try {
        const page = await request<{ total: number }>('/clusters?status=open&limit=1', { signal: controller.signal });
        if (controller.signal.aborted) return;
        setOpenAlerts(page.total);
        setAlertError('');
      } catch (error) {
        if (!controller.signal.aborted) {
          setAlertError(error instanceof Error ? error.message : 'Alerts could not be loaded.');
        }
      } finally {
        refreshing = false;
      }
    }

    function scheduleRefresh() {
      pendingRefresh ??= window.setTimeout(() => {
        pendingRefresh = undefined;
        void refreshAlerts();
      }, 1000);
    }

    void refreshAlerts();
    const stream = new EventSource('/api/v1/stream/events');
    stream.addEventListener('open', scheduleRefresh);
    stream.addEventListener('alert_cluster', scheduleRefresh);
    const poll = window.setInterval(scheduleRefresh, 10_000);
    return () => {
      stream.close();
      controller.abort();
      window.clearTimeout(pendingRefresh);
      window.clearInterval(poll);
    };
  }, []);
  const issues = agents.filter((agent) => ['degraded', 'stale', 'offline'].includes(agent.status)).length;
  return <>
    <Group justify="space-between" className="page-heading"><div><Title order={2}>Operations Overview</Title><Text c="dimmed" size="sm">Agent health and discovered telemetry across this Hanabi server.</Text></div><Button component={Link} to="/fleet" leftSection={<IconServer size={15} />}>Manage agent fleet</Button></Group>
    {fleetError && <Alert color="orange" icon={<IconAlertTriangle size={16} />} mb="md">{fleetError}</Alert>}
    <SimpleGrid cols={{ base: 2, sm: 4 }} mb="md">
      <Summary icon={<IconServer />} label="Agents" value={agents.length} detail={`${agents.filter((agent) => agent.status === 'online').length} online`} color="blue" />
      <Summary icon={<IconAlertTriangle />} label="Needs attention" value={issues} detail="Degraded, stale, or offline" color={issues ? 'orange' : 'teal'} />
      <Summary icon={<IconDatabase />} label="Sources" value={inventory?.sources.length ?? '—'} detail="Discovered telemetry" color="violet" />
      <Summary icon={<IconActivity />} label="Live EPS" value={inventory ? Math.round(inventory.total_live_eps).toLocaleString() : '—'} detail={`${(inventory?.overall_parse_health_pct ?? 0).toFixed(2)}% parser health`} color="teal" />
    </SimpleGrid>
    <SimpleGrid cols={{ base: 1, lg: 2 }}>
      <Card padding="lg"><Group justify="space-between"><div><Title order={4}>Agent health</Title><Text size="sm" c="dimmed" mt={3}>Latest reported status across the connected fleet.</Text></div><Badge color={issues ? 'orange' : 'green'} variant="light">{issues ? `${issues} need attention` : 'Healthy'}</Badge></Group>
        <Stack gap="xs" mt="md">{agents.slice(0, 6).map((agent) => <Group key={agent.agent_id} justify="space-between"><Text className="mono" size="sm">{agent.agent_id}</Text><Badge variant="light" color={agent.status === 'online' ? 'green' : agent.status === 'degraded' || agent.status === 'stale' ? 'orange' : 'gray'}>{agent.status}</Badge></Group>)}{agents.length === 0 && <Text size="sm" c="dimmed">No agents have enrolled yet.</Text>}</Stack>
        <Button component={Link} to="/fleet" variant="default" mt="md">View fleet</Button>
      </Card>
      <Card padding="lg"><Group justify="space-between"><div><Title order={4}>Telemetry sources</Title><Text size="sm" c="dimmed" mt={3}>Recent schemas and parser health.</Text></div><Badge color="blue" variant="light">{inventory?.sources.length ?? 0} sources</Badge></Group>
        <Stack gap="xs" mt="md">{inventory?.sources.slice(0, 6).map((source) => <Group key={`${source.schema}:${source.format}`} justify="space-between"><Group gap="xs"><Text className="mono" size="sm">{source.schema}</Text><Badge size="xs" variant="outline">{source.format}</Badge></Group><Text size="sm" c="dimmed">{source.parse_success_rate.toFixed(1)}% · {source.live_eps.toFixed(1)} EPS</Text></Group>)}{!inventory?.sources.length && <Text size="sm" c="dimmed">Sources appear after agents report events.</Text>}</Stack>
        <Button component={Link} to="/sources" variant="default" mt="md">View sources</Button>
      </Card>
    </SimpleGrid>
    <Card padding="lg" mt="md">
      <Group justify="space-between">
        <div>
          <Title order={4}>Alert triage</Title>
          <Text size="sm" c="dimmed">
            {openAlerts === null ? 'Open cluster count unavailable' : `${openAlerts.toLocaleString()} open clusters`}
          </Text>
          {alertError && <Text size="sm" c="orange">{alertError}</Text>}
        </div>
        <Button component={Link} to="/alerts" variant="default">View live alerts</Button>
      </Group>
    </Card>
    {!agents.length && <Card padding="lg" mt="md" className="first-agent-card"><Group><IconKey size={22} /><div><Title order={4}>Connect your first agent</Title><Text size="sm" c="dimmed">Mint an enrollment token and generate a ready-to-run install command.</Text></div><Button ml="auto" component={Link} to="/enrollment">Open Enrollment</Button></Group></Card>}
  </>;
}

function Summary({ icon, label, value, detail, color }: { icon: React.ReactNode; label: string; value: string | number; detail: string; color: string }) {
  return <Card padding="md"><Group justify="space-between"><Text size="xs" fw={700} tt="uppercase" c="dimmed">{label}</Text><span className={`summary-icon ${color}`}>{icon}</span></Group><Text size="xl" fw={700} mt="sm">{value}</Text><Text size="xs" c="dimmed">{detail}</Text></Card>;
}
