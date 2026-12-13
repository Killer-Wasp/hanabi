import { lazy, Suspense, useEffect, useState } from 'react';
import { Alert, Button, Card, Group, Stack, Table, Tabs, Text, Textarea, Title, useComputedColorScheme } from '@mantine/core';
import { IconAlertCircle, IconCheck } from '@tabler/icons-react';
import { api } from '../../api/client';
import type { SchemaClassificationConfig, SchemaClassificationResult } from '../../api/types';
import { ClassificationVisualEditor } from './ClassificationVisualEditor';

const YamlCodeEditor = lazy(() => import('./YamlCodeEditor').then((module) => ({ default: module.YamlCodeEditor })));

const sampleLines = [
  '{"eventVersion":"1.09","eventSource":"s3.amazonaws.com","eventID":"example","userIdentity":{}}',
  '{"Channel":"Microsoft-Windows-Sysmon/Operational"}',
].join('\n');

export function ClassificationEditor() {
  const [config, setConfig] = useState<SchemaClassificationConfig | null>(null);
  const [draft, setDraft] = useState('');
  const [samples, setSamples] = useState(sampleLines);
  const [preview, setPreview] = useState<SchemaClassificationResult[]>([]);
  const [loading, setLoading] = useState(true);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [mode, setMode] = useState<string | null>('visual');
  const [openedCode, setOpenedCode] = useState(false);
  const colorScheme = useComputedColorScheme('light');

  function changeMode(nextMode: string | null) {
    setMode(nextMode);
    if (nextMode === 'code') setOpenedCode(true);
  }

  async function load() {
    try {
      const next = await api.schemaClassification();
      setConfig(next);
      setDraft(next.schema_yaml);
      setError('');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Classification settings could not be loaded.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { void load(); }, []);

  async function save() {
    if (!config) return;
    setWorking(true);
    setError('');
    setNotice('');
    try {
      const next = await api.updateSchemaClassification(draft, config.version);
      setConfig(next);
      setDraft(next.schema_yaml);
      setNotice('Classification rules published.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Classification rules could not be saved.');
    } finally {
      setWorking(false);
    }
  }

  async function testDraft() {
    setWorking(true);
    setError('');
    setNotice('');
    try {
      setPreview(await api.testSchemaClassification(draft, samples.split('\n').filter((line) => line.trim())));
      setNotice('Draft compiled and sample logs were classified.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Classification preview failed.');
      setPreview([]);
    } finally {
      setWorking(false);
    }
  }

  return (
    <Card padding="md" mb="md">
      <Group justify="space-between" mb="xs">
        <div>
          <Title order={4}>Log type classification</Title>
          <Text size="sm" c="dimmed">Edit schema signatures used by agents, source telemetry, and Sigma tests.</Text>
        </div>
        <Text size="xs" c="dimmed">Version {config?.version ?? '—'}</Text>
      </Group>
      {error && <Alert color="red" icon={<IconAlertCircle size={16} />} mb="sm">{error}</Alert>}
      {notice && <Alert color="green" icon={<IconCheck size={16} />} mb="sm">{notice}</Alert>}
      <Stack gap="sm">
        {loading ? <Text size="sm" c="dimmed" py="xl" ta="center">Loading classification settings…</Text> : !config ? null : <Tabs value={mode} onChange={changeMode} keepMountedMode="display-none">
          <Tabs.List mb="sm" aria-label="Classification editor mode">
            <Tabs.Tab value="visual">Visual</Tabs.Tab>
            <Tabs.Tab value="code">Code / YAML</Tabs.Tab>
          </Tabs.List>
          <Tabs.Panel value="visual">
            <ClassificationVisualEditor
              source={draft}
              disabled={working}
              onChange={setDraft}
              onUseCode={() => changeMode('code')}
            />
          </Tabs.Panel>
          <Tabs.Panel value="code" keepMounted>
            {openedCode && <Suspense fallback={<Text size="sm" c="dimmed" py="xl" ta="center">Loading local YAML editor…</Text>}>
              <YamlCodeEditor
                value={draft}
                colorScheme={colorScheme}
                disabled={loading || working || !config}
                visible={mode === 'code'}
                onChange={setDraft}
              />
            </Suspense>}
          </Tabs.Panel>
        </Tabs>}
        <Group justify="space-between">
          <Button variant="default" disabled={!config || working} onClick={() => { setDraft(config?.builtin_yaml ?? ''); setPreview([]); }}>
            Restore platform defaults
          </Button>
          <Group>
            <Button variant="light" disabled={!config || working} onClick={() => void testDraft()}>Preview samples</Button>
            <Button disabled={!config || working || draft === config?.schema_yaml} loading={working} onClick={() => void save()}>
              Publish classification
            </Button>
          </Group>
        </Group>
        <Textarea
          label="Sample logs"
          description="One JSON, syslog, CEF, or logfmt event per line. The preview uses this draft only."
          value={samples}
          onChange={(event) => setSamples(event.currentTarget.value)}
          minRows={3}
          autosize
          disabled={working}
        />
        {preview.length > 0 && <Table.ScrollContainer minWidth={560}><Table striped withTableBorder><Table.Thead><Table.Tr><Table.Th>Format</Table.Th><Table.Th>Classified log type</Table.Th><Table.Th>Sample</Table.Th></Table.Tr></Table.Thead><Table.Tbody>
          {preview.map((result, index) => <Table.Tr key={index}><Table.Td>{result.detected_format}</Table.Td><Table.Td className="mono">{result.schema}</Table.Td><Table.Td><Text size="xs" lineClamp={2} className="mono">{result.line}</Text></Table.Td></Table.Tr>)}
        </Table.Tbody></Table></Table.ScrollContainer>}
      </Stack>
    </Card>
  );
}
