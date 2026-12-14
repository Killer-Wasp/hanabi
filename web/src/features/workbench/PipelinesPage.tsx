import { useEffect, useMemo, useState } from 'react';
import { Alert, Badge, Button, Card, Checkbox, Drawer, Group, MultiSelect, ScrollArea, SimpleGrid, Stack, Table, Text, TextInput, Textarea, Title } from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { IconCheck, IconPlus, IconRefresh, IconRoute, IconTrash, IconX } from '@tabler/icons-react';
import { workbenchApi } from './api';
import type { PipelineInfo, PipelineRouting, PipelineSummary, PipelinesList, SchemaPipelineBinding } from './types';

type PipelineSelection = { kind: 'builtin'; value: PipelineInfo } | { kind: 'custom'; value: PipelineSummary };

const exampleYaml = `name: custom_field_normalizer
priority: 50
transformations:
  - id: normalize_process_fields
    type: field_name_mapping
    mapping:
      CommandLine: process.command_line
      Image: process.executable
      User: user.name`;

export function PipelinesPage() {
  const [data, setData] = useState<PipelinesList | null>(null);
  const [selectedKey, setSelectedKey] = useState('');
  const [yaml, setYaml] = useState('');
  const [description, setDescription] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [bindings, setBindings] = useState<SchemaPipelineBinding[]>([]);
  const [defaults, setDefaults] = useState<string[]>([]);
  const [aliases, setAliases] = useState<Array<{ alias: string; target: string }>>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [validating, setValidating] = useState(false);
  const [error, setError] = useState('');
  const [validation, setValidation] = useState<{ valid: boolean; name?: string | null; error?: string | null } | null>(null);
  const [saveMessage, setSaveMessage] = useState('');
  const [drawerOpen, drawer] = useDisclosure(false);
  const [newYaml, setNewYaml] = useState(exampleYaml);
  const [newDescription, setNewDescription] = useState('');
  const [creating, setCreating] = useState(false);

  async function refresh(signal?: AbortSignal) {
    try {
      const next = await workbenchApi.pipelines(signal);
      setData(next);
      setBindings(next.routing.bindings);
      setDefaults(next.routing.default_pipelines);
      setAliases(Object.entries(next.routing.aliases).map(([alias, target]) => ({ alias, target })));
      setError('');
      setSelectedKey((current) => current || (next.builtins[0] ? `builtin:${next.builtins[0].name}` : next.custom[0] ? `custom:${next.custom[0].id}` : ''));
    } catch (reason) {
      if (reason instanceof DOMException && reason.name === 'AbortError') return;
      setError(reason instanceof Error ? reason.message : 'Pipeline settings could not be loaded.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    const controller = new AbortController();
    void refresh(controller.signal);
    return () => controller.abort();
  }, []);

  const selected = useMemo<PipelineSelection | null>(() => {
    if (!data) return null;
    if (selectedKey.startsWith('builtin:')) {
      const value = data.builtins.find((pipeline) => `builtin:${pipeline.name}` === selectedKey);
      return value ? { kind: 'builtin', value } : null;
    }
    const value = data.custom.find((pipeline) => `custom:${pipeline.id}` === selectedKey);
    return value ? { kind: 'custom', value } : null;
  }, [data, selectedKey]);

  useEffect(() => {
    if (!selected) return;
    setYaml(selected.value.yaml_content);
    setDescription(selected.kind === 'custom' ? selected.value.description : '');
    setEnabled(selected.kind === 'custom' ? selected.value.enabled : true);
    setValidation(null);
    setSaveMessage('');
  }, [selected]);

  const pipelineNames = useMemo(() => [
    ...(data?.builtins.map((pipeline) => pipeline.name) ?? []),
    ...(data?.custom.filter((pipeline) => pipeline.enabled).map((pipeline) => pipeline.name) ?? []),
  ], [data]);

  async function validateCurrent(source = yaml) {
    setValidating(true);
    setError('');
    try {
      const result = await workbenchApi.validatePipeline(source);
      setValidation(result);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Pipeline validation failed.');
    } finally {
      setValidating(false);
    }
  }

  async function saveSelected() {
    if (!selected || selected.kind !== 'custom') return;
    setSaving(true);
    setError('');
    setSaveMessage('');
    try {
      const updated = await workbenchApi.updatePipeline(selected.value.id, { yaml_content: yaml, description, enabled });
      await refresh();
      setSaveMessage(`Pipeline saved. Its version is now ${updated.version}.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Pipeline could not be saved.');
    } finally {
      setSaving(false);
    }
  }

  async function createPipeline() {
    setCreating(true);
    setError('');
    try {
      const check = await workbenchApi.validatePipeline(newYaml);
      setValidation(check);
      if (!check.valid) return;
      const created = await workbenchApi.createPipeline(newYaml, newDescription);
      await refresh();
      setSelectedKey(`custom:${created.id}`);
      setNewYaml(exampleYaml);
      setNewDescription('');
      drawer.close();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Pipeline could not be created.');
    } finally {
      setCreating(false);
    }
  }

  async function deleteSelected() {
    if (!selected || selected.kind !== 'custom') return;
    if (!window.confirm(`Delete the ${selected.value.name} pipeline? Any schema binding that uses it must be changed first.`)) return;
    setSaving(true);
    try {
      await workbenchApi.deletePipeline(selected.value.id);
      setSelectedKey('');
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Pipeline could not be deleted.');
    } finally {
      setSaving(false);
    }
  }

  async function saveRouting() {
    setSaving(true);
    setError('');
    setSaveMessage('');
    const aliasMap = Object.fromEntries(aliases.filter((entry) => entry.alias.trim()).map((entry) => [entry.alias.trim(), entry.target.trim()]));
    try {
      const routing: PipelineRouting = await workbenchApi.updateRouting({ bindings, default_pipelines: defaults, aliases: aliasMap });
      setData((current) => current ? { ...current, routing } : current);
      setBindings(routing.bindings);
      setDefaults(routing.default_pipelines);
      setAliases(Object.entries(routing.aliases).map(([alias, target]) => ({ alias, target })));
      setSaveMessage(`Schema routing saved as version ${routing.version}.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Schema routing could not be saved.');
    } finally {
      setSaving(false);
    }
  }

  return <>
    <Group justify="space-between" align="flex-start" className="page-heading">
      <div><Title order={2}>Pipelines &amp; Aliases</Title><Text c="dimmed" size="sm">Map incoming schemas to field normalizers and manage the pipeline bundle delivered to agents.</Text></div>
      <Group><Button variant="default" leftSection={<IconRefresh size={15} />} onClick={() => void refresh()}>Refresh</Button><Button leftSection={<IconPlus size={15} />} onClick={drawer.open}>New pipeline</Button></Group>
    </Group>
    {error && <Alert color="red" icon={<IconX size={16} />} mb="md">{error}</Alert>}
    {saveMessage && <Alert color="teal" icon={<IconCheck size={16} />} mb="md" withCloseButton onClose={() => setSaveMessage('')}>{saveMessage}</Alert>}
    {loading && !data ? <Card><Text c="dimmed">Loading pipeline configuration…</Text></Card> : <>
      <SimpleGrid cols={{ base: 1, lg: 2 }} mb="md">
        <Card padding={0} className="table-card">
          <Group justify="space-between" p="md"><Title order={4}>Available pipelines</Title><Badge variant="light" color="blue">{data?.builtins.length ?? 0} built-in · {data?.custom.length ?? 0} custom</Badge></Group>
          <ScrollArea><Table.ScrollContainer minWidth={480}><Table highlightOnHover><Table.Thead><Table.Tr><Table.Th>Name</Table.Th><Table.Th>Kind</Table.Th><Table.Th>Priority</Table.Th><Table.Th>Status</Table.Th></Table.Tr></Table.Thead><Table.Tbody>
            {data?.builtins.map((pipeline) => <Table.Tr key={`builtin:${pipeline.name}`} onClick={() => setSelectedKey(`builtin:${pipeline.name}`)} style={{ cursor: 'pointer' }} data-active={selectedKey === `builtin:${pipeline.name}`}><Table.Td><Text fw={650} className="mono">{pipeline.name}</Text><Text size="xs" c="dimmed">Engine-provided mapping</Text></Table.Td><Table.Td><Badge color="gray" variant="light">Built-in</Badge></Table.Td><Table.Td>—</Table.Td><Table.Td><Badge color="green" variant="light">Available</Badge></Table.Td></Table.Tr>)}
            {data?.custom.map((pipeline) => <Table.Tr key={pipeline.id} onClick={() => setSelectedKey(`custom:${pipeline.id}`)} style={{ cursor: 'pointer' }} data-active={selectedKey === `custom:${pipeline.id}`}><Table.Td><Text fw={650} className="mono">{pipeline.name}</Text><Text size="xs" c="dimmed" lineClamp={1}>{pipeline.description || 'Custom pipeline'}</Text></Table.Td><Table.Td><Badge color="blue" variant="light">Custom</Badge></Table.Td><Table.Td>{pipeline.priority}</Table.Td><Table.Td><Badge color={pipeline.enabled ? 'green' : 'gray'} variant="light">{pipeline.enabled ? 'Enabled' : 'Disabled'}</Badge></Table.Td></Table.Tr>)}
            {!data?.builtins.length && !data?.custom.length && <Table.Tr><Table.Td colSpan={4}><Text c="dimmed" ta="center" py="lg">No pipelines are available.</Text></Table.Td></Table.Tr>}
          </Table.Tbody></Table></Table.ScrollContainer></ScrollArea>
        </Card>
        <Card padding="md">
          {selected ? <Stack gap="sm">
            <Group justify="space-between" align="flex-start"><div><Group gap="xs"><Title order={4} className="mono">{selected.kind === 'builtin' ? selected.value.name : selected.value.name}</Title><Badge color={selected.kind === 'builtin' ? 'gray' : 'blue'} variant="light">{selected.kind === 'builtin' ? 'Built-in · read only' : `Custom · v${selected.value.version}`}</Badge></Group><Text size="sm" c="dimmed" mt={4}>{selected.kind === 'custom' ? 'Edit the pipeline configuration and save to distribute a new version.' : 'Built-in pipeline source shipped with Hanabi.'}</Text></div>
              {selected.kind === 'custom' && <Button color="red" variant="subtle" aria-label="Delete pipeline" onClick={() => void deleteSelected()} disabled={saving}><IconTrash size={16} /></Button>}
            </Group>
            {selected.kind === 'custom' && <><TextInput label="Description" value={description} onChange={(event) => setDescription(event.currentTarget.value)} maxLength={500} /><Checkbox label="Enabled for agent delivery" checked={enabled} onChange={(event) => setEnabled(event.currentTarget.checked)} /></>}
            <Textarea aria-label="Pipeline YAML" className="mono" minRows={15} autosize maxRows={26} value={yaml} onChange={(event) => { setYaml(event.currentTarget.value); setValidation(null); }} readOnly={selected.kind === 'builtin'} spellCheck={false} styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)', fontSize: 12, lineHeight: 1.5 } }} />
            {validation && <Alert color={validation.valid ? 'teal' : 'red'} icon={validation.valid ? <IconCheck size={16} /> : <IconX size={16} />}>{validation.valid ? `Valid pipeline${validation.name ? `: ${validation.name}` : ''}.` : validation.error || 'Pipeline YAML is invalid.'}</Alert>}
            <Group justify="space-between"><Text size="xs" c="dimmed">Priority is read from the YAML definition.</Text><Group><Button variant="default" loading={validating} onClick={() => void validateCurrent()}>Validate YAML</Button>{selected.kind === 'custom' && <Button loading={saving} onClick={() => void saveSelected()}>Save pipeline</Button>}</Group></Group>
          </Stack> : <Stack mih={280} align="center" justify="center"><IconRoute size={24} color="var(--mantine-color-dimmed)" /><Text c="dimmed">Select a pipeline to inspect its YAML.</Text></Stack>}
        </Card>
      </SimpleGrid>

      <Card padding="md" mb="md"><Group justify="space-between" mb="sm"><div><Title order={4}>Schema-to-pipeline bindings</Title><Text size="sm" c="dimmed">Set the ordered pipeline chain for each observed schema.</Text></div><Button variant="default" size="xs" leftSection={<IconPlus size={14} />} onClick={() => setBindings([...bindings, { schema: '', pipelines: [], logsource_product: null, logsource_category: null, logsource_service: null }])}>Add binding</Button></Group>
        <Stack gap="sm">{bindings.map((binding, index) => <Card key={index} padding="sm" withBorder>
          <SimpleGrid cols={{ base: 1, sm: 2, lg: 4 }}><TextInput label="Observed schema" value={binding.schema} onChange={(event) => setBindings(bindings.map((item, i) => i === index ? { ...item, schema: event.currentTarget.value } : item))} /><MultiSelect label="Pipeline order" data={pipelineNames} value={binding.pipelines} onChange={(pipelines) => setBindings(bindings.map((item, i) => i === index ? { ...item, pipelines } : item))} searchable /><TextInput label="Logsource product" value={binding.logsource_product ?? ''} onChange={(event) => setBindings(bindings.map((item, i) => i === index ? { ...item, logsource_product: event.currentTarget.value || null } : item))} /><Group align="flex-end" justify="space-between"><TextInput label="Category" value={binding.logsource_category ?? ''} onChange={(event) => setBindings(bindings.map((item, i) => i === index ? { ...item, logsource_category: event.currentTarget.value || null } : item))} /><Button variant="subtle" color="red" aria-label={`Remove ${binding.schema || 'binding'}`} onClick={() => setBindings(bindings.filter((_, i) => i !== index))}><IconTrash size={15} /></Button></Group></SimpleGrid>
          <TextInput label="Logsource service" mt="xs" value={binding.logsource_service ?? ''} onChange={(event) => setBindings(bindings.map((item, i) => i === index ? { ...item, logsource_service: event.currentTarget.value || null } : item))} />
        </Card>)}{!bindings.length && <Text c="dimmed" size="sm">No schema-specific bindings. The default pipeline chain applies to unmatched schemas.</Text>}</Stack>
        <MultiSelect mt="md" label="Default pipeline order" description="Applied to schemas without a specific binding." data={pipelineNames} value={defaults} onChange={setDefaults} searchable />
        <Group justify="flex-end" mt="md"><Button loading={saving} onClick={() => void saveRouting()}>Save bindings and aliases</Button></Group>
      </Card>

      <Card padding="md"><Group justify="space-between" mb="sm"><div><Title order={4}>Schema aliases</Title><Text size="sm" c="dimmed">Route alternate schema labels to their canonical name.</Text></div><Button variant="default" size="xs" leftSection={<IconPlus size={14} />} onClick={() => setAliases([...aliases, { alias: '', target: '' }])}>Add alias</Button></Group>
        <Stack gap="xs">{aliases.map((entry, index) => <Group key={index} align="flex-end"><TextInput label="Observed alias" className="workbench-field" value={entry.alias} onChange={(event) => setAliases(aliases.map((item, i) => i === index ? { ...item, alias: event.currentTarget.value } : item))} /><TextInput label="Canonical schema" className="workbench-field" value={entry.target} onChange={(event) => setAliases(aliases.map((item, i) => i === index ? { ...item, target: event.currentTarget.value } : item))} /><Button variant="subtle" color="red" aria-label={`Remove alias ${entry.alias || index + 1}`} onClick={() => setAliases(aliases.filter((_, i) => i !== index))}><IconTrash size={15} /></Button></Group>)}{!aliases.length && <Text size="sm" c="dimmed">No schema aliases configured.</Text>}</Stack>
      </Card>
    </>}

    <Drawer opened={drawerOpen} onClose={drawer.close} title="Create processing pipeline" position="right" size="xl">
      <Stack><Text size="sm" c="dimmed">Add a custom `rsigma` field mapping. Use Validate before saving to check the YAML.</Text><TextInput label="Description" value={newDescription} onChange={(event) => setNewDescription(event.currentTarget.value)} maxLength={500} /><Textarea label="Pipeline YAML" className="mono" minRows={18} autosize maxRows={28} value={newYaml} onChange={(event) => { setNewYaml(event.currentTarget.value); setValidation(null); }} spellCheck={false} styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)', fontSize: 12, lineHeight: 1.5 } }} />
        {validation && <Alert color={validation.valid ? 'teal' : 'red'}>{validation.valid ? `Valid pipeline${validation.name ? `: ${validation.name}` : ''}.` : validation.error || 'Pipeline YAML is invalid.'}</Alert>}
        <Group justify="space-between"><Button variant="default" loading={validating} onClick={() => void validateCurrent(newYaml)}>Validate YAML</Button><Button loading={creating} onClick={() => void createPipeline()}>Create pipeline</Button></Group>
      </Stack>
    </Drawer>
  </>;
}
