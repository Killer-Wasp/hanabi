import { useEffect, useMemo, useState } from 'react';
import {
  ActionIcon, AppShell, Avatar, Badge, Burger, Button, Group, Menu,
  Modal, NavLink, ScrollArea, Stack, Tabs, Text, TextInput, Tooltip, Alert,
  useMantineColorScheme, useMantineTheme,
} from '@mantine/core';
import { useDisclosure, useMediaQuery } from '@mantine/hooks';
import {
  IconActivity, IconAffiliate, IconChevronDown, IconCommand, IconDatabase,
  IconKey, IconLayoutDashboard, IconMoon, IconSearch, IconServer, IconSettings,
  IconAlertTriangle, IconCode, IconFilter, IconGridDots, IconRoute, IconWebhook,
  IconSun, IconUser, IconLogout,
} from '@tabler/icons-react';
import { Link, Outlet, useLocation, useNavigate } from '@tanstack/react-router';
import { useAuth } from '../auth/AuthContext';
import { useFleet } from '../features/fleet/FleetContext';

const sections = [
  { label: 'Operate', pages: [
    { path: '/', label: 'Overview', icon: IconLayoutDashboard },
    { path: '/alerts', label: 'Live Alerts', icon: IconAlertTriangle },
  ] },
  { label: 'Detection', pages: [
    { path: '/coverage', label: 'Coverage Matrix', icon: IconGridDots },
    { path: '/rules', label: 'Sigma Rules', icon: IconCode },
    { path: '/policies', label: 'Suppression Policies', icon: IconFilter },
    { path: '/pipelines', label: 'Pipelines & Aliases', icon: IconRoute },
    { path: '/sinks', label: 'Outbound Sinks', icon: IconWebhook },
  ] },
  { label: 'Pipeline & Fleet', pages: [
    { path: '/topology', label: 'Topology', icon: IconAffiliate },
    { path: '/sources', label: 'Log Sources', icon: IconDatabase },
    { path: '/fleet', label: 'Agent Fleet', icon: IconServer },
    { path: '/enrollment', label: 'Enrollment', icon: IconKey },
    { path: '/settings', label: 'Global Settings', icon: IconSettings },
  ] },
] as const;
const workspace = sections.flatMap(({ pages }) => [...pages]);
type WorkspacePage = (typeof sections)[number]['pages'][number];

export function Shell() {
  const location = useLocation();
  const navigate = useNavigate();
  const section = sections.find(({ pages }) => pages.some((page) => page.path === location.pathname));
  const currentPage = workspace.find((page) => page.path === location.pathname);
  const { user, logout } = useAuth();
  const { agents, refresh, error } = useFleet();
  const [mobileOpened, { close: closeMobile, toggle: toggleMobile }] = useDisclosure(false);
  const [collapsed, setCollapsed] = useState(false);
  const [searchOpened, { open: openSearch, close: closeSearch }] = useDisclosure(false);
  const [searchTerm, setSearchTerm] = useState('');
  const { colorScheme, toggleColorScheme } = useMantineColorScheme();
  const theme = useMantineTheme();
  const isMobile = useMediaQuery(`(max-width: ${theme.breakpoints.sm})`);
  const [logoutError, setLogoutError] = useState('');
  const online = agents.filter((agent) => agent.status === 'online').length;
  const degraded = agents.filter((agent) => agent.status === 'degraded' || agent.status === 'stale').length;

  useEffect(() => {
    const listener = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        openSearch();
      }
    };
    window.addEventListener('keydown', listener);
    return () => window.removeEventListener('keydown', listener);
  }, [openSearch]);

  useEffect(() => {
    const page = workspace.find((item) => item.path === location.pathname)?.label ?? (location.pathname === '/account' ? 'Account' : 'Hanabi');
    document.title = `${page} · Hanabi`;
    closeMobile();
  }, [location.pathname, closeMobile]);

  const results = useMemo(() => {
    const query = searchTerm.trim().toLowerCase();
    const pages = workspace.filter((page) => !query || page.label.toLowerCase().includes(query));
    const matchedAgents = agents.filter((agent) => !query || agent.agent_id.toLowerCase().includes(query));
    return { pages, agents: matchedAgents.slice(0, 5) };
  }, [agents, searchTerm]);

  const navLinks = (pages: readonly WorkspacePage[]) => pages.map(({ path, label, icon: Icon }) => (
    <NavLink
      key={path}
      component={Link}
      to={path}
      label={label}
      aria-label={label}
      leftSection={<Icon size={17} stroke={1.7} />}
      active={location.pathname === path}
      onClick={closeMobile}
      className="shell-nav-link"
    />
  ));

  return (
    <AppShell
      padding="md"
      layout="alt"
      navbar={{ width: collapsed ? 72 : 238, breakpoint: 'sm', collapsed: { mobile: !mobileOpened } }}
      header={{ height: 56 }}
      className="app-shell"
    >
      <AppShell.Navbar p={0} className="shell-navbar" inert={isMobile && !mobileOpened}>
        <Group className="brand-row" justify="space-between" wrap="nowrap" px="sm">
          <Group gap={9} wrap="nowrap">
            <span className="brand-mark" aria-hidden="true"><IconActivity size={19} stroke={2.4} /></span>
            {!collapsed && <><Text fw={800} size="lg">hanabi</Text><Badge size="xs" variant="light" color="orange">Preview</Badge></>}
          </Group>
          {!collapsed && <Tooltip label="Collapse sidebar"><ActionIcon variant="subtle" color="gray.2" aria-label="Collapse sidebar" onClick={() => setCollapsed(true)}><IconChevronDown size={15} className="collapse-chevron" /></ActionIcon></Tooltip>}
          {collapsed && <Tooltip label="Expand sidebar"><ActionIcon variant="subtle" color="gray.2" aria-label="Expand sidebar" onClick={() => setCollapsed(false)}><IconChevronDown size={15} className="expand-chevron" /></ActionIcon></Tooltip>}
        </Group>
        <ScrollArea className="sidebar-scroll" scrollbarSize={4}>
          <Stack gap="lg" p="sm">
            {sections.map(({ label, pages }) => (
              <div key={label}>
                {!collapsed && <Text className="nav-group-label">{label}</Text>}
                {navLinks(pages)}
              </div>
            ))}
          </Stack>
        </ScrollArea>
        <Menu position="top-start" shadow="md" withinPortal>
          <Menu.Target>
            <Button variant="subtle" className="account-button" aria-label="Account menu">
              <Avatar size={32} color="orange">{user?.display_name.split(/\s+/).map((part) => part[0]).slice(0, 2).join('').toUpperCase()}</Avatar>
              {!collapsed && <span className="account-meta"><Text size="sm" fw={600} truncate>{user?.display_name}</Text><Text size="xs" c="dimmed" truncate>{user?.email}</Text></span>}
            </Button>
          </Menu.Target>
          <Menu.Dropdown>
            <Menu.Item leftSection={<IconUser size={15} />} component={Link} to="/account">Account</Menu.Item>
            <Menu.Item leftSection={<IconLogout size={15} />} color="red" onClick={() => { setLogoutError(''); void logout().catch((reason: unknown) => setLogoutError(reason instanceof Error ? reason.message : 'Sign out failed.')); }}>Sign out</Menu.Item>
          </Menu.Dropdown>
        </Menu>
      </AppShell.Navbar>

      <AppShell.Header className="shell-header" px="md">
        <Group h="100%" w="100%" gap="sm" wrap="nowrap">
          <Burger opened={mobileOpened} onClick={toggleMobile} hiddenFrom="sm" size="sm" aria-expanded={mobileOpened} aria-label={mobileOpened ? 'Close navigation' : 'Open navigation'} />
          <Text className="crumb" size="sm" fw={600}>{section?.label ?? 'Administration'} <span>›</span> {currentPage?.label ?? 'Account'}</Text>
          <Button className="search-trigger" variant="default" leftSection={<IconSearch size={15} />} rightSection={<kbd>⌘K</kbd>} onClick={openSearch} aria-label="Search pages and agents">
            Search pages and agents
          </Button>
          <Group ml="auto" gap="sm" wrap="nowrap">
            {error && <Tooltip label="Refresh connection"><ActionIcon variant="subtle" color="red" aria-label="Retry fleet refresh" onClick={() => void refresh()}><IconActivity size={17} /></ActionIcon></Tooltip>}
            <Button variant="default" size="xs" className="fleet-health" onClick={() => void navigate({ to: '/fleet' })}>
              <span className={`status-dot ${degraded ? 'status-warn' : 'status-good'}`} />{online}/{agents.length} Online{degraded > 0 ? ` · ${degraded} Degraded` : ''}
            </Button>
            <ActionIcon variant="default" aria-label="Toggle color scheme" onClick={() => toggleColorScheme()}>
              {colorScheme === 'dark' ? <IconSun size={16} /> : <IconMoon size={16} />}
            </ActionIcon>
          </Group>
        </Group>
      </AppShell.Header>

      <AppShell.Main className="main-area">
        {section && location.pathname !== '/sources' && <Tabs value={location.pathname} onChange={(value) => {
          const page = workspace.find((item) => item.path === value);
          if (page) void navigate({ to: page.path });
        }} className="workspace-tabs">
          <Tabs.List>{section.pages.map(({ path, label }) => <Tabs.Tab key={path} value={path}>{label}{path === '/fleet' ? ` (${agents.length})` : ''}</Tabs.Tab>)}</Tabs.List>
        </Tabs>}
        {logoutError && <Alert color="red" title="Sign out failed" withCloseButton onClose={() => setLogoutError('')} mb="md">{logoutError} <Button size="compact-xs" variant="light" color="red" ml="xs" onClick={() => { setLogoutError(''); void logout().catch((reason: unknown) => setLogoutError(reason instanceof Error ? reason.message : 'Sign out failed.')); }}>Retry</Button></Alert>}
        <Outlet />
      </AppShell.Main>

      <Modal opened={searchOpened} onClose={() => { closeSearch(); setSearchTerm(''); }} title="Search Hanabi" centered size="lg">
        <TextInput autoFocus value={searchTerm} onChange={(event) => setSearchTerm(event.currentTarget.value)} leftSection={<IconCommand size={16} />} placeholder="Find a workspace or agent" aria-label="Search Hanabi" />
        <Stack gap="xs" mt="md">
          <Text size="xs" fw={700} c="dimmed">WORKSPACES</Text>
          {results.pages.map((page) => <Button key={page.path} variant="subtle" justify="flex-start" onClick={() => { void navigate({ to: page.path }); closeSearch(); }}>{page.label}</Button>)}
          {results.agents.length > 0 && <Text size="xs" fw={700} c="dimmed" mt="sm">AGENTS</Text>}
          {results.agents.map((agent) => <Button key={agent.agent_id} variant="subtle" justify="flex-start" leftSection={<span className={`status-dot status-${agent.status}`} />} onClick={() => { void navigate({ to: '/fleet', search: { agent: agent.agent_id } }); closeSearch(); }}>{agent.agent_id}</Button>)}
        </Stack>
      </Modal>
    </AppShell>
  );
}
