import { useEffect, useMemo, useState } from 'react';
import { Alert, Badge, Button, Card, Divider, Group, Modal, NumberInput, Select, Stack, Table, Text, TextInput, Title, Code, CopyButton, Tooltip, ActionIcon } from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { getRouteApi } from '@tanstack/react-router';
import { IconCheck, IconCopy, IconKey, IconPlus, IconTrash, IconX } from '@tabler/icons-react';
import { api } from '../../api/client';
import type { CreatedEnrollmentToken, EnrollmentToken, ServerIdentity } from '../../api/types';
import { tokenState } from '../fleet/config';
import { buildInstallTemplate, getAgentReachabilityHint, type InputSource, type InstallFormat } from './templates';

export function EnrollmentPage() {
  const [tokens, setTokens] = useState<EnrollmentToken[]>([]);
  const [identity, setIdentity] = useState<ServerIdentity | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [opened, modal] = useDisclosure(false);
  const [name, setName] = useState('');
  const [maxUses, setMaxUses] = useState<number | string>('');
  const [expiryHours, setExpiryHours] = useState<number | string>('');
  const [created, setCreated] = useState<CreatedEnrollmentToken | null>(null);
  const [serverUrl, setServerUrl] = useState(window.location.origin);
  const [agentId, setAgentId] = useState('hanabi-edge-01');
  const [source, setSource] = useState<string | null>('http');
  const [format, setFormat] = useState<string | null>('docker');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const route = getRouteApi('/authenticated/enrollment');
  const { mint } = route.useSearch();
  const navigate = route.useNavigate();

  async function refresh() {
    setLoading(true);
    try {
      const [nextTokens, nextIdentity] = await Promise.all([api.enrollmentTokens(), api.serverIdentity()]);
      setTokens(nextTokens);
      setIdentity(nextIdentity);
      setError('');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Enrollment data could not be loaded.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { void refresh(); }, []);
  useEffect(() => {
    if (mint === '1') {
      openModal();
      void navigate({ search: {}, replace: true });
    }
  }, [mint, navigate]);
  const generated = useMemo(() => created && identity ? buildInstallTemplate({
    format: (format ?? 'docker') as InstallFormat,
    source: (source ?? 'http') as InputSource,
    serverUrl,
    identity,
    token: created.token,
    agentId,
  }) : '', [created, identity, serverUrl, agentId, source, format]);

  async function createToken(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!name.trim() || (maxUses !== '' && (!Number.isInteger(Number(maxUses)) || Number(maxUses) < 1)) || (expiryHours !== '' && (!Number.isInteger(Number(expiryHours)) || Number(expiryHours) < 1))) return;
    setBusy(true); setError('');
    try {
      const token = await api.createEnrollmentToken({ name: name.trim(), max_uses: maxUses === '' ? null : Number(maxUses), expires_in_secs: expiryHours === '' ? null : Number(expiryHours) * 3600 });
      setCreated(token);
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Token could not be created.');
    } finally { setBusy(false); }
  }

  function openModal() {
    setName(''); setMaxUses(''); setExpiryHours(''); setCreated(null); setError(''); modal.open();
  }

  function closeModal() {
    setCreated(null); setName(''); modal.close();
  }

  async function revokeToken(token: EnrollmentToken) {
    setBusy(true); setError('');
    try { await api.deleteEnrollmentToken(token.id); setNotice(`Token “${token.name}” revoked.`); await refresh(); }
    catch (reason) { setError(reason instanceof Error ? reason.message : 'Token could not be revoked.'); }
    finally { setBusy(false); }
  }

  return <>
    <Group justify="space-between" className="page-heading"><div><Title order={2}>Enrollment Tokens</Title><Text c="dimmed" size="sm">Issue a token to connect a hanabi-agent, then revoke it when onboarding is complete.</Text></div><Button leftSection={<IconPlus size={16} />} onClick={openModal}>Mint Token &amp; Install Guide</Button></Group>
    {error && !opened && <Alert color="red" icon={<IconX size={16} />} mb="md">{error}</Alert>}
    {notice && <Alert color="teal" icon={<IconCheck size={16} />} mb="md" withCloseButton onClose={() => setNotice('')}>{notice}</Alert>}
    <Card padding={0} className="table-card"><Table.ScrollContainer minWidth={650}><Table striped><Table.Thead><Table.Tr><Table.Th>Name</Table.Th><Table.Th>Usage</Table.Th><Table.Th>Expires</Table.Th><Table.Th>Status</Table.Th><Table.Th /></Table.Tr></Table.Thead><Table.Tbody>
      {tokens.map((token) => { const state = tokenState(token); return <Table.Tr key={token.id}><Table.Td><Text fw={600}>{token.name}</Text><Text size="xs" c="dimmed">Created {new Date(token.created_at).toLocaleString()}</Text></Table.Td><Table.Td>{token.used_count} / {token.max_uses ?? 'Unlimited'}</Table.Td><Table.Td>{token.expires_at ? new Date(token.expires_at).toLocaleString() : 'Never'}</Table.Td><Table.Td><Badge color={state === 'Active' ? 'green' : state === 'Expired' || state === 'Exhausted' ? 'orange' : 'gray'} variant="light">{state}</Badge></Table.Td><Table.Td>{state === 'Active' && <Tooltip label="Revoke token"><ActionIcon color="red" variant="light" aria-label={`Revoke ${token.name}`} disabled={busy} onClick={() => void revokeToken(token)}><IconTrash size={15} /></ActionIcon></Tooltip>}</Table.Td></Table.Tr>; })}
      {!loading && tokens.length === 0 && <Table.Tr><Table.Td colSpan={5}><Text ta="center" c="dimmed" py="xl">No enrollment tokens yet.</Text></Table.Td></Table.Tr>}
      {loading && tokens.length === 0 && <Table.Tr><Table.Td colSpan={5}><Text ta="center" c="dimmed" py="xl">Loading enrollment tokens…</Text></Table.Td></Table.Tr>}
    </Table.Tbody></Table></Table.ScrollContainer></Card>
    <Modal opened={opened} onClose={closeModal} title={created ? 'Agent install template' : 'Create enrollment token'} size="xl" closeOnClickOutside={!busy}>
      {!created ? <form onSubmit={(event) => void createToken(event)}><Stack>
        {error && <Alert color="red">{error}</Alert>}
        <TextInput label="Token name" placeholder="e.g. edge collectors" value={name} onChange={(event) => setName(event.currentTarget.value)} required autoFocus />
        <Group grow><NumberInput label="Maximum uses" placeholder="Unlimited" min={1} max={2147483647} value={maxUses} onChange={setMaxUses} /><NumberInput label="Expires in hours" placeholder="Never" min={1} value={expiryHours} onChange={setExpiryHours} /></Group>
        <Group justify="flex-end"><Button variant="default" onClick={closeModal}>Cancel</Button><Button type="submit" loading={busy}>Create token</Button></Group>
      </Stack></form> : <Stack>
        <Alert color="orange" icon={<IconKey size={16} />} title="Copy this token before closing">The token is shown once. Closing this window clears it.</Alert>
        <Group gap="xs"><Code className="secret-token">{created.token}</Code><CopyButton value={created.token}>{({ copy, copied }) => <Button variant="default" color={copied ? 'teal' : undefined} leftSection={<IconCopy size={15} />} onClick={() => void copy()}>{copied ? 'Copied' : 'Copy token'}</Button>}</CopyButton></Group>
        <Divider label="Connection details" />
        <Group grow><TextInput label="Server URL reachable by the agent" value={serverUrl} onChange={(event) => setServerUrl(event.currentTarget.value)} /><TextInput label="Agent ID" value={agentId} onChange={(event) => setAgentId(event.currentTarget.value)} /></Group>
        <Group grow><Select label="Input source" data={[{ value: 'http', label: 'HTTP / OTLP' }, { value: 'kinesis', label: 'AWS Kinesis' }, { value: 'file', label: 'File tail' }, { value: 'stdin', label: 'Stdin replay' }]} value={source} onChange={setSource} /><Select label="Template" data={[{ value: 'docker', label: 'Docker Run' }, { value: 'compose', label: 'Docker Compose' }, { value: 'cli', label: 'CLI' }]} value={format} onChange={setFormat} /></Group>
        {getAgentReachabilityHint(serverUrl) && <Alert color={serverUrl.trim() ? 'yellow' : 'red'} title={serverUrl.trim() ? 'Use an address the agent can reach' : 'Check the server URL'}>{getAgentReachabilityHint(serverUrl)}</Alert>}
        <Code block className="install-code">{generated}</Code>
        <CopyButton value={generated}>{({ copy, copied }) => <Button leftSection={<IconCopy size={15} />} variant="default" color={copied ? 'teal' : undefined} onClick={() => void copy()}>{copied ? 'Copied' : 'Copy install template'}</Button>}</CopyButton>
        <Text size="xs" c="dimmed">Build the hanabi-agent image from the repository before running the container.</Text>
        <Group justify="flex-end"><Button onClick={closeModal}>Done</Button></Group>
      </Stack>}
    </Modal>
  </>;
}
