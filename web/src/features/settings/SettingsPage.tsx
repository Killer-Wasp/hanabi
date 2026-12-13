import { useEffect, useState } from 'react';
import { Alert, Button, Card, Group, NumberInput, SimpleGrid, Stack, Switch, Text, Title, Code, CopyButton } from '@mantine/core';
import { IconCheck, IconCopy, IconX } from '@tabler/icons-react';
import { api } from '../../api/client';
import type { AgentConfig, GlobalSettings, ServerIdentity } from '../../api/types';
import { configFields } from '../fleet/config';
import { useFleet } from '../fleet/FleetContext';

export function SettingsPage() {
  const [settings, setSettings] = useState<GlobalSettings | null>(null);
  const [identity, setIdentity] = useState<ServerIdentity | null>(null);
  const [values, setValues] = useState<AgentConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [saved, setSaved] = useState(false);
  const { refresh } = useFleet();

  useEffect(() => {
    let active = true;
    Promise.all([api.globalSettings(), api.serverIdentity()]).then(([nextSettings, nextIdentity]) => {
      if (!active) return;
      setSettings(nextSettings); setValues(nextSettings.config); setIdentity(nextIdentity);
    }).catch((reason: unknown) => setError(reason instanceof Error ? reason.message : 'Settings could not be loaded.')).finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, []);

  async function save() {
    if (!values) return;
    setSaving(true); setError(''); setSaved(false);
    try {
      const next = await api.updateGlobalSettings(values);
      setSettings(next); setValues(next.config); setSaved(true); await refresh();
    } catch (reason) { setError(reason instanceof Error ? reason.message : 'Settings could not be saved.'); }
    finally { setSaving(false); }
  }

  return <>
    <Title order={2} className="page-heading">Global Agent Settings &amp; Server Identity</Title>
    <Text c="dimmed" size="sm" mb="md">Defaults for every enrolled agent unless a custom override is set. Current version g{settings?.version ?? '—'}.</Text>
    {error && <Alert color="red" icon={<IconX size={16} />} mb="md">{error}</Alert>}
    {saved && <Alert color="teal" icon={<IconCheck size={16} />} mb="md" withCloseButton onClose={() => setSaved(false)}>Global defaults saved as version g{settings?.version}.</Alert>}
    <SimpleGrid cols={{ base: 1, lg: 2 }}>
      <Card padding="lg"><Group justify="space-between" mb="md"><Title order={4}>AgentConfig Defaults</Title><Text size="sm" c="dimmed">Version g{settings?.version ?? '—'}</Text></Group>
        {loading || !values ? <Text c="dimmed">Loading global settings…</Text> : <Stack>
          <SimpleGrid cols={{ base: 1, sm: 2 }}>{configFields.map(({ key, label, min, max, hint }) => <div key={key}>
            {typeof values[key] === 'boolean' ? <Switch label={label} description={hint} checked={Boolean(values[key])} onChange={(event) => setValues({ ...values, [key]: event.currentTarget.checked })} /> : <NumberInput label={label} description={hint} min={min} max={max} value={values[key] as number} onChange={(next) => { if (typeof next === 'number') setValues({ ...values, [key]: next }); }} />}
          </div>)}</SimpleGrid>
          <Group justify="flex-end"><Button loading={saving} onClick={() => void save()}>Save global defaults</Button></Group>
        </Stack>}
      </Card>
      <Card padding="lg"><Group justify="space-between" mb="md"><Title order={4}>Ed25519 Server Identity</Title><Text size="sm" c="dimmed">Agent server proof</Text></Group>
        {identity ? <Stack gap="sm"><div><Text size="xs" fw={700} c="dimmed" mb={4}>SERVER ID</Text><Code block>{identity.server_id}</Code></div><div><Text size="xs" fw={700} c="dimmed" mb={4}>HANABI_SERVER_PUBKEY</Text><Code block className="identity-key">{identity.server_pubkey}</Code></div><CopyButton value={identity.server_pubkey}>{({ copy, copied }) => <Button variant="default" color={copied ? 'teal' : undefined} leftSection={<IconCopy size={15} />} onClick={() => void copy()}>{copied ? 'Copied' : 'Copy public key'}</Button>}</CopyButton></Stack> : <Text c="dimmed">Loading server identity…</Text>}
      </Card>
    </SimpleGrid>
  </>;
}
