import { useEffect, useMemo, useState } from 'react';
import { Alert, Badge, Button, Card, Group, Modal, Skeleton, Stack, Table, Text, Textarea, TextInput, Title } from '@mantine/core';
import { IconCheck, IconPlus, IconRefresh, IconX } from '@tabler/icons-react';
import { detectionApi, type SigmaRule } from './api';

const samplePolicy = `title: Suppress known maintenance activity
id: 00000000-0000-4000-8000-000000000002
status: experimental
description: Suppress an approved administrative activity.
logsource:
  category: process_creation
filter:
  rules:
    - REPLACE-WITH-SIGMA-RULE-ID
  selection:
    User: svc-maintenance
  condition: not selection`;

export function PoliciesPage() {
  const [policies, setPolicies] = useState<SigmaRule[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [query, setQuery] = useState('');
  const [editing, setEditing] = useState<SigmaRule | null>(null);
  const [yaml, setYaml] = useState(samplePolicy);
  const [enabled, setEnabled] = useState(true);
  const [opened, setOpened] = useState(false);
  const [saving, setSaving] = useState(false);

  async function refresh() {
    try { setPolicies(await detectionApi.policies()); setError(''); }
    catch (reason) { setError(reason instanceof Error ? reason.message : 'Suppression policies could not be loaded.'); }
    finally { setLoading(false); }
  }
  useEffect(() => { void refresh(); }, []);

  const visible = useMemo(() => policies.filter((policy) => !query || [policy.title, policy.sigma_id, policy.description, policy.pack_name, ...policy.filter_target_rules].some((value) => value.toLowerCase().includes(query.toLowerCase()))), [policies, query]);

  function create() { setEditing(null); setYaml(samplePolicy); setEnabled(true); setOpened(true); }
  function edit(policy: SigmaRule) { setEditing(policy); setYaml(policy.yaml_content); setEnabled(policy.enabled); setOpened(true); }

  async function save() {
    setSaving(true); setError('');
    try {
      if (editing) {
        await detectionApi.updateRule(editing.id, { yaml_content: yaml, enabled, pack_name: editing.pack_name || 'suppression' });
      } else {
        await detectionApi.createPolicy(yaml, enabled);
      }
      setNotice(`Policy ${editing ? 'updated' : 'created'} and ${enabled ? 'enabled' : 'disabled'}.`);
      setOpened(false);
      await refresh();
    } catch (reason) { setError(reason instanceof Error ? reason.message : 'Policy could not be saved.'); }
    finally { setSaving(false); }
  }

  async function toggle(policy: SigmaRule) {
    try { await detectionApi.updateRule(policy.id, { enabled: !policy.enabled }); setNotice(`${policy.title} ${policy.enabled ? 'disabled' : 'enabled'}.`); await refresh(); }
    catch (reason) { setError(reason instanceof Error ? reason.message : 'Policy status could not be changed.'); }
  }

  async function remove(policy: SigmaRule) {
    if (!window.confirm(`Delete suppression policy “${policy.title}”?`)) return;
    try { await detectionApi.deleteRule(policy.id); setNotice(`${policy.title} deleted.`); await refresh(); }
    catch (reason) { setError(reason instanceof Error ? reason.message : 'Policy could not be deleted.'); }
  }

  return <>
    <Group justify="space-between" align="flex-start" className="page-heading"><div><Title order={2}>Suppression Policies</Title><Text c="dimmed" size="sm">Manage Sigma <code>filter:</code> rules distributed to agents to suppress known benign detections.</Text></div><Group><Button variant="default" leftSection={<IconRefresh size={15} />} onClick={() => void refresh()}>Refresh</Button><Button leftSection={<IconPlus size={15} />} onClick={create}>New policy</Button></Group></Group>
    <Group mb="md"><TextInput value={query} onChange={(event) => setQuery(event.currentTarget.value)} placeholder="Search policies, target rules, or IDs" aria-label="Search suppression policies" w={{ base: '100%', sm: 460 }} /><Badge variant="light" color="teal">{policies.filter((policy) => policy.enabled).length} enabled</Badge></Group>
    {notice && <Alert color="teal" icon={<IconCheck size={15} />} withCloseButton onClose={() => setNotice('')} mb="md">{notice}</Alert>}
    {error && <Alert color="red" icon={<IconX size={15} />} title="Policy operation failed" withCloseButton onClose={() => setError('')} mb="md">{error}</Alert>}
    <Card padding={0} className="table-card"><Table.ScrollContainer minWidth={820}><Table highlightOnHover><Table.Thead><Table.Tr><Table.Th>Policy</Table.Th><Table.Th>Targets</Table.Th><Table.Th>Logsource</Table.Th><Table.Th>Pack</Table.Th><Table.Th>Status</Table.Th><Table.Th>Updated</Table.Th><Table.Th /></Table.Tr></Table.Thead><Table.Tbody>
      {visible.map((policy) => <Table.Tr key={policy.id}><Table.Td><Text fw={600}>{policy.title}</Text><Text size="xs" c="dimmed" className="mono">{policy.sigma_id}</Text><Text size="xs" c="dimmed" lineClamp={2}>{policy.description}</Text></Table.Td><Table.Td>{policy.filter_target_rules.length ? policy.filter_target_rules.map((target) => <Badge key={target} size="sm" variant="light" color="blue" mr={4} mb={4}>{target}</Badge>) : <Text size="sm" c="dimmed">All rules</Text>}</Table.Td><Table.Td>{[policy.logsource_product, policy.logsource_category, policy.logsource_service].filter(Boolean).join(' / ') || 'Any'}</Table.Td><Table.Td>{policy.pack_name}</Table.Td><Table.Td><Badge color={policy.enabled ? 'green' : 'gray'} variant="light">{policy.enabled ? 'Enabled' : 'Disabled'}</Badge></Table.Td><Table.Td>{new Date(policy.updated_at).toLocaleString()}</Table.Td><Table.Td><Group gap={4} wrap="nowrap"><Button size="compact-xs" variant="default" onClick={() => edit(policy)}>Edit</Button><Button size="compact-xs" variant="subtle" onClick={() => void toggle(policy)}>{policy.enabled ? 'Disable' : 'Enable'}</Button><Button size="compact-xs" color="red" variant="subtle" onClick={() => void remove(policy)}>Delete</Button></Group></Table.Td></Table.Tr>)}
      {loading && policies.length === 0 && <Table.Tr><Table.Td colSpan={7}><Stack py="md">{[1, 2, 3].map((item) => <Skeleton key={item} h={48} />)}</Stack></Table.Td></Table.Tr>}
      {!loading && visible.length === 0 && <Table.Tr><Table.Td colSpan={7}><Text ta="center" c="dimmed" py="xl">No suppression policies match this search.</Text></Table.Td></Table.Tr>}
    </Table.Tbody></Table></Table.ScrollContainer></Card>
    <Modal opened={opened} onClose={() => setOpened(false)} title={editing ? `Edit · ${editing.title}` : 'New Sigma suppression policy'} size="xl" centered>
      <Stack><Text size="sm" c="dimmed">Use a Sigma <code>filter:</code> document. The server validates the YAML and agents receive enabled policies with the Sigma bundle.</Text><Textarea label="Sigma filter YAML" aria-label="Suppression policy YAML" value={yaml} onChange={(event) => setYaml(event.currentTarget.value)} minRows={18} autosize maxRows={28} styles={{ input: { fontFamily: 'monospace' } }} /><Group justify="space-between"><Badge color={enabled ? 'green' : 'gray'}>{enabled ? 'Will be enabled' : 'Will be disabled'}</Badge><Group><Button variant="default" onClick={() => setOpened(false)}>Cancel</Button><Button onClick={() => void save()} loading={saving}>{editing ? 'Save policy' : 'Create policy'}</Button></Group></Group></Stack>
    </Modal>
  </>;
}

