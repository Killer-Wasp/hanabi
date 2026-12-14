import { useEffect, useState } from 'react';
import { Group, Tabs, Text, Title } from '@mantine/core';
import { getRouteApi } from '@tanstack/react-router';
import { ClassificationEditor } from './ClassificationEditor';
import { SourcesOverviewPanel } from './SourcesOverviewPanel';

const sourcesRoute = getRouteApi('/authenticated/sources');

/** Log source inventory and classification settings. */
export function SourcesPage() {
  const { tab } = sourcesRoute.useSearch();
  const navigate = sourcesRoute.useNavigate();
  const selectedTab = tab ?? 'overview';
  const [openedConfiguration, setOpenedConfiguration] = useState(selectedTab === 'configuration');

  useEffect(() => {
    if (selectedTab === 'configuration') setOpenedConfiguration(true);
  }, [selectedTab]);

  function changeTab(value: string | null) {
    if (value !== 'overview' && value !== 'configuration') return;
    if (value === 'configuration') setOpenedConfiguration(true);
    void navigate({ search: value === 'configuration' ? { tab: 'configuration' } : {} });
  }

  return (
    <>
      <Group className="page-heading" mb="sm">
        <div>
          <Title order={2}>Log Sources</Title>
          <Text c="dimmed" size="sm">Review discovered telemetry and configure incoming log classification.</Text>
        </div>
      </Group>
      <Tabs
        value={selectedTab}
        onChange={changeTab}
        keepMountedMode="display-none"
      >
        <Tabs.List aria-label="Log sources sections" className="workspace-tabs">
          <Tabs.Tab value="overview">Overview</Tabs.Tab>
          <Tabs.Tab value="configuration">Configuration</Tabs.Tab>
        </Tabs.List>
        <Tabs.Panel value="overview" keepMounted>
          <SourcesOverviewPanel active={selectedTab === 'overview'} />
        </Tabs.Panel>
        <Tabs.Panel value="configuration" keepMounted>
          {openedConfiguration && <ClassificationEditor />}
        </Tabs.Panel>
      </Tabs>
    </>
  );
}
