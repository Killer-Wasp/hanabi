import { useEffect, useState } from 'react';
import { Alert, Badge, Button, Card, Code, CopyButton, Drawer, Group, Skeleton, Stack, Text } from '@mantine/core';
import { api } from '../../api/client';
import type { LiveSamples } from '../../api/types';

export interface SampleFilter {
  schema?: string;
  agent_id?: string;
}

export function SampleDrawer({ filter, onClose }: { filter: SampleFilter | null; onClose: () => void }) {
  return (
    <Drawer
      opened={filter !== null}
      onClose={onClose}
      title={`Live samples · ${filter?.schema ?? filter?.agent_id ?? ''}`}
      position="right"
      size="xl"
    >
      {filter && <SampleList key={JSON.stringify(filter)} filter={filter} />}
    </Drawer>
  );
}

function SampleList({ filter }: { filter: SampleFilter }) {
  const [samples, setSamples] = useState<LiveSamples | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    let timer: number;
    async function refresh() {
      try {
        const result = await api.samples({ ...filter, limit: 25 }, controller.signal);
        if (controller.signal.aborted) return;
        setSamples(result);
        setError('');
      } catch (reason) {
        if (!controller.signal.aborted) {
          setError(reason instanceof Error ? reason.message : 'Samples could not be loaded.');
        }
      } finally {
        if (!controller.signal.aborted) timer = window.setTimeout(() => void refresh(), 5000);
      }
    }
    void refresh();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [filter]);

  return (
    <Stack>
      {error && <Alert color="orange">{error}</Alert>}
      {!samples && !error && <Skeleton height={80} />}
      {samples && samples.samples.length === 0 && (
        <Alert color="gray">No samples have been captured for this selection yet.</Alert>
      )}
      {samples?.samples.map(({ agent_id, sample }, index) => (
        <Card key={`${agent_id}:${sample.captured_at}:${index}`} p="sm">
          <Group justify="space-between">
            <Group gap="xs">
              <Badge variant="outline">{agent_id}</Badge>
              <Badge variant="light">{sample.schema} · {sample.format}</Badge>
              <Text size="xs" c="dimmed">{new Date(sample.captured_at).toLocaleTimeString()}</Text>
            </Group>
            <CopyButton value={sample.raw_line}>
              {({ copy, copied }) => <Button size="compact-xs" variant="subtle" onClick={copy}>{copied ? 'Copied' : 'Copy'}</Button>}
            </CopyButton>
          </Group>
          {sample.matched_rule_titles.length > 0 && (
            <Text size="xs" c="orange" mt="xs">Matched {sample.matched_rule_titles.join(', ')}</Text>
          )}
          <Code block className="sample-code">{sample.raw_line}</Code>
        </Card>
      ))}
    </Stack>
  );
}
