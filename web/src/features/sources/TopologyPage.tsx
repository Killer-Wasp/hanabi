import { useEffect, useState } from 'react';
import { Alert, Badge, Card, Group, SimpleGrid, Skeleton, Stack, Text, Title } from '@mantine/core';
import { IconArrowRight, IconDatabase, IconServer } from '@tabler/icons-react';
import { api } from '../../api/client';
import type { SourcesInventory } from '../../api/types';
import { ButtonLink } from '../../app/ButtonLink';
import { useFleet } from '../fleet/FleetContext';

export function TopologyPage() {
  const { agents, loading, error: fleetError } = useFleet();
  const [inventory, setInventory] = useState<SourcesInventory | null>(null);
  const [sourceError, setSourceError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    void api.sources(controller.signal).then(setInventory).catch((error: unknown) => {
      if (!controller.signal.aborted) {
        setSourceError(error instanceof Error ? error.message : 'Sources could not be loaded.');
      }
    });
    return () => controller.abort();
  }, []);
  return <>
    <Group className="page-heading"><div><Title order={2}>Telemetry Topology</Title><Text c="dimmed" size="sm">Agent inputs and discovered schemas reported to this server.</Text></div></Group>
    {(fleetError || sourceError) && <Alert color="orange" mb="md">{fleetError || sourceError}</Alert>}
    {loading && !agents.length && <Skeleton height={120} />}
    <SimpleGrid cols={{ base: 1, lg: 2 }} spacing="md">
      {agents.map((agent) => {
        const sources = inventory?.sources.filter((source) => source.agent_ids.includes(agent.agent_id)) ?? [];
        return <Card key={agent.agent_id} padding="lg"><Group justify="space-between"><Group><span className="topology-icon"><IconServer size={18} /></span><div><ButtonLink size="compact-sm" variant="subtle" to="/fleet" search={{ agent: agent.agent_id }}>{agent.agent_id}</ButtonLink><Text size="xs" c="dimmed">{agent.source_type} · {agent.status}</Text></div></Group><Badge color={agent.status === 'online' ? 'green' : 'orange'} variant="light">{agent.eps.toFixed(1)} EPS</Badge></Group>
          <div className="topology-flow"><span className="flow-line" /><IconArrowRight size={16} /></div>
          <Stack gap="xs">{sources.map((source) => <Group key={`${source.schema}:${source.format}`} justify="space-between" className="topology-source"><Group gap="xs"><IconDatabase size={15} /><Text className="mono" size="sm">{source.schema}</Text><Badge size="xs" variant="outline">{source.format}</Badge></Group><Text size="xs" c="dimmed">{source.parse_success_rate.toFixed(1)}% parse</Text></Group>)}{!sources.length && <Text size="sm" c="dimmed">No source schemas have been reported by this agent yet.</Text>}</Stack>
        </Card>;
      })}
    </SimpleGrid>
    {!loading && !fleetError && !agents.length && <Card p="xl" ta="center"><IconServer size={28} /><Title order={4} mt="sm">Topology appears after enrollment</Title><Text c="dimmed" mt="xs">Connect an agent to map its discovered telemetry.</Text></Card>}
  </>;
}
