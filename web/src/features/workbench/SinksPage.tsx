import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { Alert, Badge, Button, Card, Checkbox, Group, Modal, PasswordInput, Select, Stack, Switch, Table, Text, TextInput, Title } from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { IconAlertTriangle, IconCheck, IconPlus, IconRefresh, IconSend, IconTrash, IconX } from '@tabler/icons-react';
import { workbenchApi } from './api';
import type { Severity, SinkSummary, SinkTest, SinkType } from './types';

const severityOptions: Severity[] = ['informational', 'low', 'medium', 'high', 'critical'];
const severityColor: Record<Severity, string> = { informational: 'gray', low: 'blue', medium: 'yellow', high: 'orange', critical: 'red' };

export function SinksPage() {
  const [sinks, setSinks] = useState<SinkSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testingId, setTestingId] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [testResults, setTestResults] = useState<Record<string, SinkTest | string>>({});
  const [opened, modal] = useDisclosure(false);
  const [editing, setEditing] = useState<SinkSummary | null>(null);
  const [name, setName] = useState('');
  const [sinkType, setSinkType] = useState<SinkType>('webhook');
  const [endpoint, setEndpoint] = useState('');
  const [authHeader, setAuthHeader] = useState('');
  const [clearAuth, setClearAuth] = useState(false);
  const [severity, setSeverity] = useState<Severity>('medium');
  const [enabled, setEnabled] = useState(true);

  async function refresh(signal?: AbortSignal) {
    try {
      setSinks(await workbenchApi.sinks(signal));
      setError('');
    } catch (reason) {
      if (reason instanceof DOMException && reason.name === 'AbortError') return;
      setError(reason instanceof Error ? reason.message : 'Outbound destinations could not be loaded.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    const controller = new AbortController();
    void refresh(controller.signal);
    return () => controller.abort();
  }, []);

  function openEditor(sink: SinkSummary | null) {
    setEditing(sink);
    setName(sink?.name ?? '');
    setSinkType(sink?.sink_type ?? 'webhook');
    setEndpoint(sink?.endpoint_url ?? '');
    setAuthHeader('');
    setClearAuth(false);
    setSeverity(sink?.min_severity ?? 'medium');
    setEnabled(sink?.enabled ?? true);
    modal.open();
  }

  async function saveSink(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError('');
    setNotice('');
    try {
      if (editing) {
        const body = {
          name: name.trim(), sink_type: sinkType, endpoint_url: endpoint.trim(), min_severity: severity, enabled,
          ...((authHeader || clearAuth) ? { auth_header: clearAuth ? '' : authHeader } : {}),
        };
        await workbenchApi.updateSink(editing.id, body);
      } else {
        await workbenchApi.createSink({ name: name.trim(), sink_type: sinkType, endpoint_url: endpoint.trim(), auth_header: authHeader, min_severity: severity, enabled });
      }
      modal.close();
      setNotice(editing ? 'Destination updated.' : 'Destination added.');
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Destination could not be saved.');
    } finally {
      setSaving(false);
    }
  }

  async function toggleSink(sink: SinkSummary, checked: boolean) {
    setError('');
    try {
      const updated = await workbenchApi.updateSink(sink.id, { enabled: checked });
      setSinks((current) => current.map((item) => item.id === updated.id ? updated : item));
      setNotice(`${sink.name} ${checked ? 'enabled' : 'disabled'}.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Destination status could not be changed.');
    }
  }

  async function testSink(sink: SinkSummary) {
    setTestingId(sink.id);
    setTestResults((current) => { const next = { ...current }; delete next[sink.id]; return next; });
    try {
      const result = await workbenchApi.testSink(sink.id);
      setTestResults((current) => ({ ...current, [sink.id]: result }));
    } catch (reason) {
      setTestResults((current) => ({ ...current, [sink.id]: reason instanceof Error ? reason.message : 'Connectivity test failed.' }));
    } finally {
      setTestingId('');
    }
  }

  async function deleteSink(sink: SinkSummary) {
    if (!window.confirm(`Remove ${sink.name}? Future clusters will no longer be sent to this destination.`)) return;
    setError('');
    try {
      await workbenchApi.deleteSink(sink.id);
      setSinks((current) => current.filter((item) => item.id !== sink.id));
      setNotice('Destination removed.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Destination could not be removed.');
    }
  }

  return <>
    <Group justify="space-between" align="flex-start" className="page-heading">
      <div><Title order={2}>Outbound Sinks</Title><Text c="dimmed" size="sm">Send new alert clusters to configured Webhook and Splunk HEC destinations.</Text></div>
      <Group><Button variant="default" leftSection={<IconRefresh size={15} />} onClick={() => void refresh()}>Refresh</Button><Button leftSection={<IconPlus size={15} />} onClick={() => openEditor(null)}>Add destination</Button></Group>
    </Group>
    {error && <Alert color="red" icon={<IconX size={16} />} mb="md">{error}</Alert>}
    {notice && <Alert color="teal" icon={<IconCheck size={16} />} mb="md" withCloseButton onClose={() => setNotice('')}>{notice}</Alert>}
    <Card padding={0} className="table-card"><Table.ScrollContainer minWidth={850}><Table highlightOnHover><Table.Thead><Table.Tr><Table.Th>Destination</Table.Th><Table.Th>Type</Table.Th><Table.Th>Minimum severity</Table.Th><Table.Th>Endpoint</Table.Th><Table.Th>Authorization</Table.Th><Table.Th>Enabled</Table.Th><Table.Th>Actions</Table.Th></Table.Tr></Table.Thead><Table.Tbody>
      {sinks.map((sink) => {
        const result = testResults[sink.id];
        return <Table.Tr key={sink.id}><Table.Td><Text fw={650}>{sink.name}</Text>{typeof result === 'string' && <Text size="xs" c="red">{result}</Text>}{result && typeof result !== 'string' && <Text size="xs" c={result.success ? 'teal' : 'orange'}>{result.success ? `Test succeeded · HTTP ${result.status_code ?? 'OK'}` : `Test failed${result.status_code ? ` · HTTP ${result.status_code}` : ''}${result.error ? ` · ${result.error}` : ''}`}</Text>}</Table.Td>
          <Table.Td><Badge variant="light" color="blue">{sink.sink_type === 'splunk_hec' ? 'Splunk HEC' : 'Webhook'}</Badge></Table.Td><Table.Td><Badge variant="light" color={severityColor[sink.min_severity]}>{sink.min_severity}</Badge></Table.Td><Table.Td className="mono"><Text size="xs" maw={300} truncate title={sink.endpoint_url}>{sink.endpoint_url}</Text></Table.Td><Table.Td><Badge variant="light" color={sink.has_auth_header ? 'green' : 'gray'}>{sink.has_auth_header ? 'Configured' : 'None'}</Badge></Table.Td><Table.Td><Switch aria-label={`Enable ${sink.name}`} checked={sink.enabled} onChange={(event) => void toggleSink(sink, event.currentTarget.checked)} /></Table.Td>
          <Table.Td><Group gap="xs" wrap="nowrap"><Button size="xs" variant="default" onClick={() => openEditor(sink)}>Edit</Button><Button size="xs" variant="light" leftSection={<IconSend size={14} />} loading={testingId === sink.id} onClick={() => void testSink(sink)}>Test</Button><Button size="xs" variant="subtle" color="red" aria-label={`Remove ${sink.name}`} onClick={() => void deleteSink(sink)}><IconTrash size={15} /></Button></Group></Table.Td>
        </Table.Tr>;
      })}
      {!loading && sinks.length === 0 && <Table.Tr><Table.Td colSpan={7}><Text ta="center" c="dimmed" py="xl">No destinations configured yet. Add a webhook or Splunk HEC sink to route new alert clusters.</Text></Table.Td></Table.Tr>}
      {loading && sinks.length === 0 && <Table.Tr><Table.Td colSpan={7}><Text ta="center" c="dimmed" py="xl">Loading outbound destinations…</Text></Table.Td></Table.Tr>}
    </Table.Tbody></Table></Table.ScrollContainer></Card>

    <Modal opened={opened} onClose={modal.close} title={editing ? 'Edit outbound sink' : 'Add outbound sink'} centered size="lg">
      <form onSubmit={(event) => void saveSink(event)}><Stack>
        <TextInput label="Name" required maxLength={200} value={name} onChange={(event) => setName(event.currentTarget.value)} />
        <Select label="Destination type" data={[{ value: 'webhook', label: 'Webhook' }, { value: 'splunk_hec', label: 'Splunk HEC' }]} value={sinkType} onChange={(value) => { if (value === 'webhook' || value === 'splunk_hec') setSinkType(value); }} allowDeselect={false} />
        <TextInput label="Endpoint URL" type="url" placeholder="https://…" required value={endpoint} onChange={(event) => setEndpoint(event.currentTarget.value)} />
        <Select label="Minimum severity" data={severityOptions.map((value) => ({ value, label: value }))} value={severity} onChange={(value) => { if (severityOptions.includes(value as Severity)) setSeverity(value as Severity); }} allowDeselect={false} />
        <PasswordInput label="Authorization header value" placeholder={editing?.has_auth_header ? 'Leave blank to keep the stored header' : 'Optional'} value={authHeader} onChange={(event) => setAuthHeader(event.currentTarget.value)} autoComplete="new-password" />
        {editing?.has_auth_header && <Checkbox label="Clear the stored authorization header" checked={clearAuth} onChange={(event) => setClearAuth(event.currentTarget.checked)} />}
        <Switch label="Enabled" checked={enabled} onChange={(event) => setEnabled(event.currentTarget.checked)} />
        {editing?.has_auth_header && <Alert color="gray" icon={<IconAlertTriangle size={16} />}><Text size="sm">The existing secret is hidden. Enter a new value to replace it, or select the option above to clear it.</Text></Alert>}
        <Group justify="flex-end"><Button variant="default" onClick={modal.close}>Cancel</Button><Button type="submit" loading={saving}>{editing ? 'Save destination' : 'Add destination'}</Button></Group>
      </Stack></form>
    </Modal>
  </>;
}
