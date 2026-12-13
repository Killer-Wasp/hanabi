import { useEffect, useMemo, useState } from 'react';
import { Alert, Anchor, Badge, Button, Card, Drawer, Group, MultiSelect, Progress, Select, SimpleGrid, Stack, Table, Text, TextInput, Title } from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { IconActivity, IconAlertTriangle, IconBell, IconDatabase, IconDownload, IconRefresh, IconX } from '@tabler/icons-react';
import { workbenchApi } from './api';
import type { CoveragePreset, CoverageResponse, CoverageStatus, CoverageTechnique } from './types';

const presets: Array<{ value: CoveragePreset; label: string }> = [
  { value: 'balanced', label: 'Balanced' },
  { value: 'enterprise_windows', label: 'Enterprise Windows' },
  { value: 'cloud_aws', label: 'Cloud AWS' },
  { value: 'linux_server', label: 'Linux Server' },
  { value: 'network_edge', label: 'Network Edge' },
];

const statusInfo: Record<CoverageStatus, { label: string; color: string; className: string }> = {
  active_healthy: { label: 'Active & healthy', color: 'teal', className: 'coverage-active' },
  partial: { label: 'Partial telemetry', color: 'blue', className: 'coverage-partial' },
  enabled_no_telemetry: { label: 'Enabled · no telemetry', color: 'orange', className: 'coverage-warning' },
  data_ready_no_rule: { label: 'Telemetry · no rule', color: 'violet', className: 'coverage-data-ready' },
  disabled_only: { label: 'Disabled or uncovered', color: 'gray', className: 'coverage-disabled' },
};

export function CoveragePage() {
  const [coverage, setCoverage] = useState<CoverageResponse | null>(null);
  const [preset, setPreset] = useState<CoveragePreset>('balanced');
  const [filter, setFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState<string[]>([]);
  const [selected, setSelected] = useState<CoverageTechnique | null>(null);
  const [opened, drawer] = useDisclosure(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  async function refresh(nextPreset = preset, signal?: AbortSignal) {
    try {
      const result = await workbenchApi.coverage(nextPreset, signal);
      setCoverage(result);
      setError('');
    } catch (reason) {
      if (reason instanceof DOMException && reason.name === 'AbortError') return;
      setError(reason instanceof Error ? reason.message : 'ATT&CK coverage could not be loaded.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    const controller = new AbortController();
    void refresh(preset, controller.signal);
    return () => controller.abort();
  }, [preset]);

  const filteredTechniques = useMemo(() => {
    if (!coverage) return [];
    const query = filter.trim().toLowerCase();
    return coverage.techniques.filter((technique) => {
      const textMatch = !query || technique.technique_id.toLowerCase().includes(query)
        || technique.tactics.some((tactic) => tactic.toLowerCase().includes(query))
        || technique.rules.some((rule) => rule.title.toLowerCase().includes(query) || rule.sigma_id.toLowerCase().includes(query));
      return textMatch && (!statusFilter.length || statusFilter.includes(technique.status));
    });
  }, [coverage, filter, statusFilter]);

  const visibleIds = useMemo(() => new Set(filteredTechniques.map((technique) => technique.technique_id)), [filteredTechniques]);

  function downloadJson() {
    if (!coverage) return;
    const blob = new Blob([JSON.stringify(coverage, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `hanabi-attack-coverage-${preset}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  function selectTechnique(technique: CoverageTechnique) {
    setSelected(technique);
    drawer.open();
  }

  return <>
    <Group justify="space-between" align="flex-start" className="page-heading">
      <div><Title order={2}>ATT&amp;CK Coverage</Title><Text c="dimmed" size="sm">Compare enabled detections with live schema telemetry, parser health, and recent alerts.</Text></div>
      <Group><Select aria-label="Coverage weighting preset" data={presets} value={preset} onChange={(value) => { if (presets.some((item) => item.value === value)) setPreset(value as CoveragePreset); }} allowDeselect={false} w={220} /><Button variant="default" leftSection={<IconRefresh size={15} />} onClick={() => void refresh()}>Refresh</Button><Button variant="default" leftSection={<IconDownload size={15} />} onClick={downloadJson} disabled={!coverage}>Export JSON</Button><Button component="a" href={`/api/v1/coverage?${new URLSearchParams({ preset, format: 'csv' })}`} download="hanabi-attack-coverage.csv" leftSection={<IconDownload size={15} />}>Export CSV</Button></Group>
    </Group>
    {error && <Alert color="red" icon={<IconX size={16} />} mb="md">{error} {coverage && 'Showing the last successful report.'}</Alert>}
    {loading && !coverage ? <Card><Text c="dimmed">Loading ATT&amp;CK coverage…</Text></Card> : coverage && <>
      <SimpleGrid cols={{ base: 1, sm: 2, lg: 4 }} mb="md">
        <Card><Text size="xs" tt="uppercase" c="dimmed" fw={700}>Weighted coverage</Text><Group align="baseline" gap="xs"><Text size="xl" fw={750}>{coverage.weighted_coverage_pct.toFixed(1)}%</Text><Text size="xs" c="dimmed">{presets.find((item) => item.value === preset)?.label}</Text></Group><Progress value={coverage.weighted_coverage_pct} color="orange" mt="xs" /></Card>
        <Card><Text size="xs" tt="uppercase" c="dimmed" fw={700}>Active agents</Text><Group gap="xs" mt="xs"><IconActivity size={18} color="var(--mantine-color-teal-6)" /><Text size="xl" fw={750}>{coverage.active_agents}</Text></Group></Card>
        <Card><Text size="xs" tt="uppercase" c="dimmed" fw={700}>Overall parser health</Text><Group gap="xs" mt="xs"><IconDatabase size={18} color="var(--mantine-color-blue-6)" /><Text size="xl" fw={750}>{coverage.overall_parse_health_pct.toFixed(2)}%</Text></Group></Card>
        <Card><Text size="xs" tt="uppercase" c="dimmed" fw={700}>Observed schemas</Text><Text size="xl" fw={750} mt="xs">{Object.keys(coverage.observed_schemas).length}</Text><Text size="xs" c="dimmed" lineClamp={1}>{Object.keys(coverage.observed_schemas).join(', ') || 'No active telemetry'}</Text></Card>
      </SimpleGrid>

      <Card padding="md" mb="md"><Group justify="space-between" align="flex-end" mb="md"><div><Title order={4}>Technique matrix</Title><Text size="sm" c="dimmed">{filteredTechniques.length} of {coverage.techniques.length} techniques shown. Select a technique to inspect mapped rules and telemetry.</Text></div><TextInput label="Search techniques or rules" placeholder="T1059, PowerShell, rule title…" value={filter} onChange={(event) => setFilter(event.currentTarget.value)} w={{ base: '100%', sm: 300 }} /></Group>
        <MultiSelect label="Filter by coverage state" placeholder="All states" data={Object.entries(statusInfo).map(([value, info]) => ({ value, label: info.label }))} value={statusFilter} onChange={setStatusFilter} clearable searchable mb="md" />
        <SimpleGrid cols={{ base: 1, sm: 2, xl: 4 }} spacing="sm">
          {coverage.tactics.map((tactic) => {
            const techniques = tactic.techniques.filter((technique) => visibleIds.has(technique.technique_id));
            if (!techniques.length) return null;
            return <Card key={tactic.tactic} padding="sm" className="coverage-tactic-card"><Group justify="space-between" mb="xs"><Text fw={700} tt="capitalize">{tactic.tactic}</Text><Badge variant="light" color="gray">{techniques.length}</Badge></Group><Stack gap="xs">{techniques.map((technique) => {
              const info = statusInfo[technique.status];
              return <Button key={technique.technique_id} variant="default" color={info.color} className={`coverage-technique ${info.className}`} onClick={() => selectTechnique(technique)} styles={{ root: { height: 'auto', minHeight: 88, padding: 10 }, inner: { width: '100%' }, label: { width: '100%', whiteSpace: 'normal' } }}>
                <Stack gap={5} align="stretch"><Group justify="space-between" wrap="nowrap"><Text className="mono" fw={750} size="xs">{technique.technique_id}</Text><Text className="mono" size="xs" c="dimmed">{technique.weight.toFixed(2).replace(/0+$/, '').replace(/\.$/, '')}×</Text></Group><Text size="sm" fw={600} lineClamp={2}>{technique.rules[0]?.title || technique.technique_id}</Text><Group justify="space-between" wrap="nowrap"><Badge size="xs" variant="light" color={info.color}>{info.label}</Badge><Text size="xs" c="dimmed">{technique.enabled_rule_count}/{technique.total_rule_count} rules</Text></Group><Group justify="space-between" c="dimmed"><Text size="xs"><IconDatabase size={12} /> {technique.observed_schemas.length} schemas</Text><Text size="xs"><IconBell size={12} /> {technique.alert_count_24h}</Text></Group></Stack>
              </Button>;
            })}</Stack></Card>;
          })}
        </SimpleGrid>
        {!filteredTechniques.length && <Text c="dimmed" ta="center" py="xl">No ATT&amp;CK techniques match those filters.</Text>}
      </Card>

      <Card padding={0} className="table-card"><Group p="md" pb={0}><div><Title order={4}>Schema health</Title><Text size="sm" c="dimmed">Telemetry and parser status across active agents.</Text></div></Group><Table.ScrollContainer minWidth={780}><Table><Table.Thead><Table.Tr><Table.Th>Schema</Table.Th><Table.Th>Parser health</Table.Th><Table.Th>Events</Table.Th><Table.Th>Live EPS</Table.Th><Table.Th>Agents</Table.Th><Table.Th>Drift</Table.Th></Table.Tr></Table.Thead><Table.Tbody>
        {coverage.schema_health.map((schema) => <Table.Tr key={schema.schema}><Table.Td><Text fw={650} className="mono">{schema.schema}</Text>{schema.observed_fields.length > 0 && <Text size="xs" c="dimmed" lineClamp={1}>Fields: {schema.observed_fields.slice(0, 5).join(', ')}</Text>}</Table.Td><Table.Td><Group gap="xs"><Progress value={schema.parse_success_rate * 100} w={100} color={schema.parse_success_rate >= 0.99 ? 'teal' : schema.parse_success_rate >= 0.9 ? 'orange' : 'red'} /><Text size="sm">{(schema.parse_success_rate * 100).toFixed(2)}%</Text></Group></Table.Td><Table.Td>{schema.events_total.toLocaleString()}</Table.Td><Table.Td>{schema.live_eps.toLocaleString()}</Table.Td><Table.Td>{schema.active_agents}</Table.Td><Table.Td>{schema.drift_warnings.length ? <Badge color="orange" variant="light">{schema.drift_warnings.length} warning{schema.drift_warnings.length === 1 ? '' : 's'}</Badge> : <Badge color="teal" variant="light">Clear</Badge>}</Table.Td></Table.Tr>)}
        {!coverage.schema_health.length && <Table.Tr><Table.Td colSpan={6}><Text c="dimmed" ta="center" py="lg">Schema health appears when agents report telemetry.</Text></Table.Td></Table.Tr>}
      </Table.Tbody></Table></Table.ScrollContainer></Card>
    </>}

    <Drawer opened={opened} onClose={drawer.close} title={selected ? `${selected.technique_id} · ${selected.rules[0]?.title ?? 'Technique details'}` : 'Technique details'} position="right" size="lg">
      {selected && <Stack>
        <Group><Badge color={statusInfo[selected.status].color} variant="light">{statusInfo[selected.status].label}</Badge><Badge variant="light" color="gray">Weight {selected.weight.toFixed(2)}×</Badge><Badge variant="light" color="orange"><IconBell size={12} /> {selected.alert_count_24h} alerts in 24h</Badge></Group>
        <div><Text size="xs" fw={700} c="dimmed" tt="uppercase">Tactics</Text><Text>{selected.tactics.join(', ')}</Text></div>
        <SimpleGrid cols={2}><div><Text size="xs" fw={700} c="dimmed" tt="uppercase">Enabled rules</Text><Text fw={650}>{selected.enabled_rule_count} / {selected.total_rule_count}</Text></div><div><Text size="xs" fw={700} c="dimmed" tt="uppercase">Schemas observed</Text><Text fw={650}>{selected.observed_schemas.length ? selected.observed_schemas.join(', ') : 'None'}</Text></div></SimpleGrid>
        <div><Text size="xs" fw={700} c="dimmed" tt="uppercase">Expected schemas</Text><Group gap="xs" mt={4}>{selected.expected_schemas.map((schema) => <Badge key={schema} variant="outline" className="mono">{schema}</Badge>)}</Group></div>
        {selected.drift_warnings.length > 0 && <Alert color="orange" icon={<IconAlertTriangle size={16} />} title="Telemetry drift">{selected.drift_warnings.map((warning) => <Text key={warning.message} size="sm">{warning.message}</Text>)}</Alert>}
        <div><Title order={5} mb="xs">Mapped detection rules</Title><Stack gap="xs">{selected.rules.map((rule) => <Card key={rule.id} padding="sm" withBorder><Group justify="space-between" align="flex-start"><div><Text fw={650}>{rule.title}</Text><Text size="xs" c="dimmed" className="mono">{rule.sigma_id} · {rule.level}</Text></div><Badge color={rule.enabled ? 'green' : 'gray'} variant="light">{rule.enabled ? 'Enabled' : 'Disabled'}</Badge></Group><Group mt="xs" gap="xs"><Badge variant="outline">{rule.logsource_product || 'Any product'}</Badge>{rule.logsource_category && <Badge variant="outline">{rule.logsource_category}</Badge>}{rule.logsource_service && <Badge variant="outline">{rule.logsource_service}</Badge>}</Group><Anchor href={`/rules?search=${encodeURIComponent(rule.title)}`} size="sm" mt="xs" display="inline-block">Open rule</Anchor></Card>)}{!selected.rules.length && <Text size="sm" c="dimmed">No Sigma rules map to this technique.</Text>}</Stack></div>
        <Anchor href={`/rules?search=${encodeURIComponent(selected.technique_id)}`} size="sm">Find rules for {selected.technique_id}</Anchor>
      </Stack>}
    </Drawer>
  </>;
}
