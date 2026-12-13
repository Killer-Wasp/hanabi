import { getRouteApi } from '@tanstack/react-router';
import { useEffect, useMemo, useState } from 'react';
import {
  Alert, Badge, Button, Card, Checkbox, Code, Divider, Group, Modal, ScrollArea,
  Skeleton, Stack, Switch, Table, Text, Textarea, TextInput, Title,
} from '@mantine/core';
import { IconCheck, IconCode, IconPlayerPlay, IconPlus, IconRefresh, IconSearch, IconX } from '@tabler/icons-react';
import { detectionApi, type LintResult, type RuleTestResult, type SigmaRule } from './api';

const newRuleYaml = `title: New Hanabi detection rule
id: 00000000-0000-4000-8000-000000000001
status: experimental
description: Describe the behavior this rule detects.
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: \\powershell.exe
  condition: selection
level: medium
tags: []`;

const matchesRuleSearch = (rule: SigmaRule, term: string) => !term || [rule.id, rule.title, rule.sigma_id, rule.description, rule.pack_name, ...rule.mitre_tags].some((value) => value.toLowerCase().includes(term.toLowerCase()));
const pretty = (value: string) => value.replaceAll('_', ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());

export function RulesPage() {
  const [rules, setRules] = useState<SigmaRule[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const { search, rule, technique } = getRouteApi('/authenticated/rules').useSearch();
  const routeQuery = search ?? rule ?? technique ?? '';
  const [query, setQuery] = useState(routeQuery);
  useEffect(() => setQuery(routeQuery), [routeQuery]);
  const [editing, setEditing] = useState<SigmaRule | null>(null);
  const [yaml, setYaml] = useState(newRuleYaml);
  const [pack, setPack] = useState('custom');
  const [enabled, setEnabled] = useState(true);
  const [editorOpen, setEditorOpen] = useState(false);
  const [lint, setLint] = useState<LintResult | null>(null);
  const [linting, setLinting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [sampleLogs, setSampleLogs] = useState('');
  const [includeFilters, setIncludeFilters] = useState(true);
  const [usePipelines, setUsePipelines] = useState(true);
  const [correlation, setCorrelation] = useState(false);
  const [testResult, setTestResult] = useState<RuleTestResult | null>(null);
  const [testing, setTesting] = useState(false);
  const [testError, setTestError] = useState('');

  async function refresh() {
    try { setRules(await detectionApi.rules()); setError(''); }
    catch (reason) { setError(reason instanceof Error ? reason.message : 'Sigma rules could not be loaded.'); }
    finally { setLoading(false); }
  }
  useEffect(() => { void refresh(); }, []);

  const visible = useMemo(() => rules.filter((rule) => matchesRuleSearch(rule, query)).sort((a, b) => a.title.localeCompare(b.title)), [rules, query]);

  function openCreate() {
    const id = crypto.randomUUID?.();
    setEditing(null);
    setYaml(id ? newRuleYaml.replace('00000000-0000-4000-8000-000000000001', id) : newRuleYaml);
    setPack('custom');
    setEnabled(true);
    setLint(null);
    setTestResult(null);
    setEditorOpen(true);
  }
  function openEdit(rule: SigmaRule) {
    setEditing(rule); setYaml(rule.yaml_content); setPack(rule.pack_name); setEnabled(rule.enabled); setLint(null); setTestResult(null); setEditorOpen(true);
  }

  async function runLint() {
    setLinting(true); setLint(null);
    try { setLint(await detectionApi.lint(yaml)); }
    catch (reason) { setError(reason instanceof Error ? reason.message : 'Sigma lint failed.'); }
    finally { setLinting(false); }
  }

  async function saveRule() {
    setSaving(true); setError(''); setNotice('');
    try {
      const lintResult = lint ?? await detectionApi.lint(yaml);
      setLint(lintResult);
      if (!lintResult.valid) return;
      const saved = editing
        ? await detectionApi.updateRule(editing.id, { yaml_content: yaml, enabled, pack_name: pack.trim() || 'custom' })
        : await detectionApi.createRule({ yaml_content: yaml, enabled, pack_name: pack.trim() || 'custom' });
      setNotice(`${saved.title} ${editing ? 'updated' : 'created'}.`);
      setEditorOpen(false);
      await refresh();
    } catch (reason) { setError(reason instanceof Error ? reason.message : 'Rule could not be saved.'); }
    finally { setSaving(false); }
  }

  async function toggleRule(rule: SigmaRule) {
    setError('');
    try { await detectionApi.updateRule(rule.id, { enabled: !rule.enabled }); setNotice(`${rule.title} ${rule.enabled ? 'disabled' : 'enabled'}.`); await refresh(); }
    catch (reason) { setError(reason instanceof Error ? reason.message : 'Rule status could not be changed.'); }
  }

  async function deleteRule(rule: SigmaRule) {
    if (!window.confirm(`Delete “${rule.title}”? Agents will stop receiving this rule on their next sync.`)) return;
    try { await detectionApi.deleteRule(rule.id); setNotice(`${rule.title} deleted.`); await refresh(); }
    catch (reason) { setError(reason instanceof Error ? reason.message : 'Rule could not be deleted.'); }
  }

  async function testRule() {
    setTesting(true); setTestError(''); setTestResult(null);
    try {
      setTestResult(await detectionApi.test({
        yaml_content: yaml,
        sample_logs: sampleLogs.split(/\r?\n/).filter((line) => line.trim().length > 0),
        enable_correlation: correlation,
        include_active_filters: includeFilters,
        use_configured_pipelines: usePipelines,
      }));
    } catch (reason) { setTestError(reason instanceof Error ? reason.message : 'Rule dry-run failed.'); }
    finally { setTesting(false); }
  }

  return <>
    <Group justify="space-between" align="flex-start" className="page-heading"><div><Title order={2}>Sigma Rules &amp; Workbench</Title><Text c="dimmed" size="sm">Edit Sigma YAML, lint it with the server, and safely test sample events against the active pipeline.</Text></div><Group><Button variant="default" leftSection={<IconRefresh size={15} />} onClick={() => void refresh()}>Refresh</Button><Button leftSection={<IconPlus size={15} />} onClick={openCreate}>New rule</Button></Group></Group>
    <Group mb="md"><TextInput value={query} onChange={(event) => setQuery(event.currentTarget.value)} placeholder="Search title, logsource, pack, or ATT&amp;CK technique" aria-label="Search Sigma rules" leftSection={<IconSearch size={15} />} w={{ base: '100%', sm: 460 }} /><Text size="sm" c="dimmed">{visible.length} of {rules.length} rules</Text></Group>
    {notice && <Alert color="teal" icon={<IconCheck size={15} />} withCloseButton onClose={() => setNotice('')} mb="md">{notice}</Alert>}
    {error && <Alert color="red" icon={<IconX size={15} />} title="Rule operation failed" withCloseButton onClose={() => setError('')} mb="md">{error}</Alert>}
    <Card padding={0} className="table-card"><Table.ScrollContainer minWidth={980}><Table highlightOnHover><Table.Thead><Table.Tr><Table.Th>Rule</Table.Th><Table.Th>Kind / severity</Table.Th><Table.Th>Logsource</Table.Th><Table.Th>ATT&amp;CK</Table.Th><Table.Th>Pack</Table.Th><Table.Th>State</Table.Th><Table.Th /></Table.Tr></Table.Thead><Table.Tbody>
      {visible.map((rule) => <Table.Tr key={rule.id}><Table.Td><Text fw={600}>{rule.title}</Text><Text size="xs" c="dimmed" className="mono">{rule.sigma_id}</Text></Table.Td><Table.Td><Badge variant="light">{pretty(rule.rule_kind)}</Badge> <Badge variant="outline" color="orange">{pretty(rule.level)}</Badge></Table.Td><Table.Td>{[rule.logsource_product, rule.logsource_category, rule.logsource_service].filter(Boolean).join(' / ') || 'Any'}</Table.Td><Table.Td><Group gap={4} wrap="wrap">{rule.mitre_tags.slice(0, 3).map((tag) => <Badge key={tag} size="xs" variant="light" color="violet">{tag}</Badge>)}{rule.mitre_tags.length > 3 && <Text size="xs" c="dimmed">+{rule.mitre_tags.length - 3}</Text>}</Group></Table.Td><Table.Td>{rule.pack_name}</Table.Td><Table.Td><Badge color={rule.enabled ? 'green' : 'gray'} variant="light">{rule.enabled ? 'Enabled' : 'Disabled'}</Badge></Table.Td><Table.Td><Group gap={4} wrap="nowrap"><Button size="compact-xs" variant="default" onClick={() => openEdit(rule)}>Edit</Button><Button size="compact-xs" variant="subtle" onClick={() => void toggleRule(rule)}>{rule.enabled ? 'Disable' : 'Enable'}</Button><Button size="compact-xs" color="red" variant="subtle" onClick={() => void deleteRule(rule)}>Delete</Button></Group></Table.Td></Table.Tr>)}
      {loading && rules.length === 0 && <Table.Tr><Table.Td colSpan={7}><Stack py="md">{[1, 2, 3].map((item) => <Skeleton key={item} h={48} />)}</Stack></Table.Td></Table.Tr>}
      {!loading && visible.length === 0 && <Table.Tr><Table.Td colSpan={7}><Text ta="center" c="dimmed" py="xl">No Sigma rules match this search.</Text></Table.Td></Table.Tr>}
    </Table.Tbody></Table></Table.ScrollContainer></Card>

    <Modal opened={editorOpen} onClose={() => setEditorOpen(false)} title={editing ? `Edit · ${editing.title}` : 'New Sigma detection rule'} size="xl" centered>
      <Stack>
        <Group grow><TextInput label="Rule pack" value={pack} onChange={(event) => setPack(event.currentTarget.value)} placeholder="custom" /><Switch label="Distribute to agents" checked={enabled} onChange={(event) => setEnabled(event.currentTarget.checked)} mt="lg" /></Group>
        <Textarea label="Sigma YAML" aria-label="Sigma YAML editor" value={yaml} onChange={(event) => { setYaml(event.currentTarget.value); setLint(null); }} minRows={18} autosize maxRows={30} styles={{ input: { fontFamily: 'monospace' } }} />
        <Group justify="space-between"><Button variant="default" leftSection={<IconCode size={15} />} onClick={() => void runLint()} loading={linting}>Lint YAML</Button><Group><Button variant="default" onClick={() => void testRule()} leftSection={<IconPlayerPlay size={15} />} loading={testing} disabled={!sampleLogs.trim()}>Dry-run sample logs</Button><Button onClick={() => void saveRule()} loading={saving}>{editing ? 'Save changes' : 'Create rule'}</Button></Group></Group>
        {lint && <Alert color={lint.valid ? 'teal' : 'red'} title={lint.valid ? 'Sigma YAML is valid' : 'Lint errors found'}>{lint.diagnostics.length ? <Stack gap={4}>{lint.diagnostics.map((diagnostic, index) => <Text key={`${diagnostic.rule}-${index}`} size="sm"><b>{diagnostic.severity}</b>{diagnostic.line ? ` at ${diagnostic.line}:${diagnostic.column ?? 1}` : ''} · {diagnostic.message} <Text span c="dimmed">({diagnostic.path || diagnostic.rule})</Text></Text>)}</Stack> : 'No diagnostics.'}</Alert>}
        <Divider label="Dry-run options" />
        <Textarea label="Sample log events (one JSON / syslog line per row)" value={sampleLogs} onChange={(event) => setSampleLogs(event.currentTarget.value)} placeholder={'{"event": "process started", "Image": "powershell.exe"}'} minRows={4} autosize maxRows={10} styles={{ input: { fontFamily: 'monospace' } }} />
        <Group gap="lg"><Checkbox label="Use server configured pipelines and aliases" checked={usePipelines} onChange={(event) => setUsePipelines(event.currentTarget.checked)} /><Checkbox label="Apply active suppression filters" checked={includeFilters} onChange={(event) => setIncludeFilters(event.currentTarget.checked)} /><Checkbox label="Evaluate correlations" checked={correlation} onChange={(event) => setCorrelation(event.currentTarget.checked)} /></Group>
        {testError && <Alert color="red">{testError}</Alert>}
        {testResult && <Card withBorder padding="sm"><Group justify="space-between"><Text fw={700}>Dry-run results</Text><Badge color={testResult.results.some((row) => row.matched) ? 'orange' : 'teal'}>{testResult.results.filter((row) => row.matched).length} matched / {testResult.results.length} events</Badge></Group><ScrollArea mah={300} mt="sm"><Stack gap="sm">{testResult.results.map((row, index) => <Card key={index} withBorder padding="sm"><Group justify="space-between"><Group gap="xs"><Badge variant="light">{row.detected_format}</Badge><Badge variant="outline">{row.detected_schema}</Badge></Group>{row.suppressed && <Badge color="teal">Suppressed by policy</Badge>}</Group><Code block mt="xs">{row.line}</Code>{row.matched_rules.map((match, matchIndex) => <Text key={matchIndex} size="sm" mt="xs">{match.level} · {match.rule_title}{match.sigma_id ? ` (${match.sigma_id})` : ''}</Text>)}{!row.matched_rules.length && <Text size="xs" c="dimmed" mt="xs">No rule matched this event.</Text>}</Card>)}</Stack></ScrollArea></Card>}
      </Stack>
    </Modal>
  </>;
}

