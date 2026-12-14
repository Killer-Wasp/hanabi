import { ButtonLink } from '../../app/ButtonLink';
import { useCallback, useEffect, useState } from 'react';
import { Alert, Badge, Button, Card, Group, Progress, SimpleGrid, Stack, Table, Text, Title, Skeleton } from '@mantine/core';
import { IconActivity, IconX } from '@tabler/icons-react';
import { api } from '../../api/client';
import type { SourcesInventory } from '../../api/types';
import { SampleDrawer, type SampleFilter } from './SampleDrawer';

const color: Record<string, string> = { healthy: 'green', active: 'green', degraded: 'orange', stale: 'yellow', inactive: 'gray', unknown: 'gray' };

export function SourcesOverviewPanel({ active }: { active: boolean }) {
  const [inventory, setInventory] = useState<SourcesInventory | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [sampleFilter, setSampleFilter] = useState<SampleFilter | null>(null);

  const refresh = useCallback(async () => {
    try { setInventory(await api.sources()); setError(''); }
    catch (reason) { setError(reason instanceof Error ? reason.message : 'Sources could not be loaded.'); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => {
    if (!active) return;
    void refresh();
    const interval = window.setInterval(() => void refresh(), 12000);
    return () => window.clearInterval(interval);
  }, [active, refresh]);
  useEffect(() => {
    if (!active) setSampleFilter(null);
  }, [active]);
  const items = inventory?.sources ?? [];
  const maxAlerts = Math.max(1, ...items.map((item) => item.alert_count_24h));

  return <>
    <Group justify="space-between" className="page-heading"><div><Title order={2}>Discovered Sources</Title><Text c="dimmed" size="sm">Telemetry streams linked to reporting agents, parser health, and detection rules.</Text></div><Button variant="default" leftSection={<IconActivity size={15} />} onClick={() => void refresh()}>Refresh</Button></Group>
    {error && <Alert color="red" icon={<IconX size={16} />} mb="md">{error} {items.length > 0 && 'Showing the last loaded inventory.'}</Alert>}
    {loading && !inventory ? <Skeleton height={260} radius="md" /> : <>
      <SimpleGrid cols={{ base: 1, md: 3 }} mb="md">
        <Card p="md"><Text size="xs" tt="uppercase" c="dimmed" fw={700}>Discovered sources</Text><Text size="xl" fw={700}>{items.length}</Text></Card>
        <Card p="md"><Text size="xs" tt="uppercase" c="dimmed" fw={700}>Live events per second</Text><Text size="xl" fw={700}>{(inventory?.total_live_eps ?? 0).toLocaleString()}</Text></Card>
        <Card p="md"><Text size="xs" tt="uppercase" c="dimmed" fw={700}>Overall parse health</Text><Text size="xl" fw={700}>{(inventory?.overall_parse_health_pct ?? 0).toFixed(2)}%</Text></Card>
      </SimpleGrid>
      <Card padding="md" mb="md"><Group justify="space-between" mb="md"><Title order={4}>Top Sources by 24h Alert Volume</Title><Text size="xs" c="dimmed">Critical · High · Medium · Other</Text></Group><Stack gap="sm">
        {(inventory?.top_sources_by_alerts ?? []).map((source) => {
          const { critical_count, high_count, medium_count, alert_count_24h } = source;
          const counts = [
            { label: 'Critical', count: critical_count, color: 'red.8' },
            { label: 'High', count: high_count, color: 'orange.7' },
            { label: 'Medium', count: medium_count, color: 'yellow.6' },
            { label: 'Other', count: Math.max(0, alert_count_24h - critical_count - high_count - medium_count), color: 'gray.5' },
          ];
          return (
            <Group key={`${source.schema}:${source.format}`} wrap="nowrap">
              <Text className="mono source-label" size="sm">{source.schema} <Text span c="dimmed">({source.format})</Text></Text>
              <Progress.Root flex={1} size="sm">
                {counts.filter(({ count }) => count > 0).map(({ label, count, color }) => (
                  <Progress.Section
                    key={label}
                    value={count / maxAlerts * 100}
                    color={color}
                    aria-label={`${label} · ${count} alerts`}
                    title={`${label} · ${count} alerts`}
                  />
                ))}
              </Progress.Root>
              <Text className="mono" size="sm" w={90} ta="right">{alert_count_24h} alerts</Text>
            </Group>
          );
        })}
        {!inventory?.top_sources_by_alerts.length && <Text c="dimmed" size="sm">Alert volume will appear as source data arrives.</Text>}
      </Stack></Card>
      <Card padding={0} className="table-card"><Group p="md" pb={0}><Title order={4}>Discovered Telemetry Inventory ({items.length})</Title></Group><Table.ScrollContainer minWidth={820}><Table><Table.Thead><Table.Tr><Table.Th>Source &amp; vendor</Table.Th><Table.Th>Status &amp; health</Table.Th><Table.Th>Live EPS</Table.Th><Table.Th>Active rules</Table.Th><Table.Th>Agents</Table.Th><Table.Th /></Table.Tr></Table.Thead><Table.Tbody>
        {items.map((source) => <Table.Tr key={`${source.schema}:${source.format}`}><Table.Td><Group gap="xs"><Text className="mono" fw={700}>{source.schema}</Text><Badge variant="light" color="blue">{source.format}</Badge></Group><Text size="xs" c="dimmed">{source.vendor ?? 'Unknown vendor'}{source.product ? ` / ${source.product}` : ''}</Text><Text size="xs" c="dimmed">{source.hosts.join(', ')}</Text>{source.drift_warnings.map((warning, index) => <Text key={index} size="xs" c="orange">{warning.message}</Text>)}</Table.Td><Table.Td><Badge color={color[source.status] ?? 'gray'} variant="light">{source.status}</Badge><Text size="sm" mt={4}>{source.parse_success_rate.toFixed(2)}% parse OK</Text></Table.Td><Table.Td className="mono">{source.live_eps.toLocaleString()}</Table.Td><Table.Td><Stack gap={3}>{source.active_rules.map((rule) => <ButtonLink key={rule.id} size="compact-xs" variant="subtle" to="/rules" search={{ rule: rule.id }}>{rule.title}</ButtonLink>)}{!source.active_rules.length && <Text size="xs" c="dimmed">No active rules</Text>}</Stack></Table.Td><Table.Td>{source.agent_ids.map((id) => <ButtonLink key={id} size="compact-xs" variant="subtle" to="/fleet" search={{ agent: id }}>{id}</ButtonLink>)}</Table.Td><Table.Td><Button size="xs" variant="default" onClick={() => setSampleFilter({ schema: source.schema })}>Tap samples</Button></Table.Td></Table.Tr>)}
        {!items.length && <Table.Tr><Table.Td colSpan={6}><Text c="dimmed" ta="center" py="xl">Sources appear after agents begin reporting telemetry.</Text></Table.Td></Table.Tr>}
      </Table.Tbody></Table></Table.ScrollContainer></Card>
    </>}
    <SampleDrawer filter={active ? sampleFilter : null} onClose={() => setSampleFilter(null)} />
  </>;
}
