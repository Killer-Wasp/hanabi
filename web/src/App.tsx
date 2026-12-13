import { useEffect } from 'react';
import { Alert, Center, Loader } from '@mantine/core';
import {
  createRootRoute, createRoute, createRouter, lazyRouteComponent,
  Outlet, RouterProvider, useRouter,
} from '@tanstack/react-router';
import { Shell } from './app/Shell';
import { AuthProvider, useAuth } from './auth/AuthContext';
import { ProtectedRoute } from './auth/ProtectedRoute';
import { FleetProvider } from './features/fleet/FleetContext';

function AppLayout() {
  const { loading, error } = useAuth();
  if (loading) return <Center mih="100vh"><Loader color="orange" aria-label="Checking sign-in" /></Center>;
  return <>
    {error && <div className="session-warning"><Alert color="orange" title="Unable to check your session">{error}</Alert></div>}
    <Outlet />
  </>;
}

function RedirectToOverview() {
  const router = useRouter();

  useEffect(() => {
    router.history.replace('/');
  }, [router]);

  return null;
}

const root = createRootRoute({
  component: () => <AuthProvider><AppLayout /></AuthProvider>,
  notFoundComponent: RedirectToOverview,
});
const login = createRoute({
  getParentRoute: () => root,
  path: 'login',
  component: lazyRouteComponent(() => import('./auth/LoginPage'), 'LoginPage'),
});
const authenticated = createRoute({
  getParentRoute: () => root,
  id: 'authenticated',
  component: () => <ProtectedRoute><FleetProvider><Shell /></FleetProvider></ProtectedRoute>,
});
const overview = createRoute({
  getParentRoute: () => authenticated,
  path: '/',
  component: lazyRouteComponent(() => import('./features/overview/OverviewPage'), 'OverviewPage'),
});
const topology = createRoute({
  getParentRoute: () => authenticated,
  path: 'topology',
  component: lazyRouteComponent(() => import('./features/sources/TopologyPage'), 'TopologyPage'),
});
const sources = createRoute({
  getParentRoute: () => authenticated,
  path: 'sources',
  validateSearch: (search: Record<string, unknown>): { tab?: 'configuration' } =>
    search.tab === 'configuration' ? { tab: 'configuration' } : {},
  component: lazyRouteComponent(() => import('./features/sources/SourcesPage'), 'SourcesPage'),
});
const fleet = createRoute({
  getParentRoute: () => authenticated,
  path: 'fleet',
  validateSearch: (search: Record<string, unknown>): { agent?: string } =>
    typeof search.agent === 'string' ? { agent: search.agent } : {},
  component: lazyRouteComponent(() => import('./features/fleet/FleetPage'), 'FleetPage'),
});
const enrollment = createRoute({
  getParentRoute: () => authenticated,
  path: 'enrollment',
  validateSearch: (search: Record<string, unknown>): { mint?: '1' } =>
    search.mint === '1' ? { mint: '1' } : {},
  component: lazyRouteComponent(() => import('./features/enrollment/EnrollmentPage'), 'EnrollmentPage'),
});
const settings = createRoute({
  getParentRoute: () => authenticated,
  path: 'settings',
  component: lazyRouteComponent(() => import('./features/settings/SettingsPage'), 'SettingsPage'),
});
const account = createRoute({
  getParentRoute: () => authenticated,
  path: 'account',
  component: lazyRouteComponent(() => import('./auth/AccountPage'), 'AccountPage'),
});

const alerts = createRoute({
  getParentRoute: () => authenticated,
  path: 'alerts',
  component: lazyRouteComponent(() => import('./features/detection/AlertsPage'), 'AlertsPage'),
});
const rules = createRoute({
  getParentRoute: () => authenticated,
  path: 'rules',
  validateSearch: (search: Record<string, unknown>): { rule?: string; technique?: string; search?: string } => ({
    rule: typeof search.rule === 'string' ? search.rule : undefined,
    technique: typeof search.technique === 'string' ? search.technique : undefined,
    search: typeof search.search === 'string' ? search.search : undefined,
  }),
  component: lazyRouteComponent(() => import('./features/detection/RulesPage'), 'RulesPage'),
});
const policies = createRoute({
  getParentRoute: () => authenticated,
  path: 'policies',
  component: lazyRouteComponent(() => import('./features/detection/PoliciesPage'), 'PoliciesPage'),
});
const pipelines = createRoute({
  getParentRoute: () => authenticated,
  path: 'pipelines',
  component: lazyRouteComponent(() => import('./features/workbench/PipelinesPage'), 'PipelinesPage'),
});
const coverage = createRoute({
  getParentRoute: () => authenticated,
  path: 'coverage',
  component: lazyRouteComponent(() => import('./features/workbench/CoveragePage'), 'CoveragePage'),
});
const sinks = createRoute({
  getParentRoute: () => authenticated,
  path: 'sinks',
  component: lazyRouteComponent(() => import('./features/workbench/SinksPage'), 'SinksPage'),
});

const router = createRouter({
  routeTree: root.addChildren([login, authenticated.addChildren([overview, topology, sources, fleet, enrollment, settings, account, alerts, rules, policies, pipelines, coverage, sinks])]),
  parseSearch: (search) => Object.fromEntries(new URLSearchParams(search)),
  stringifySearch: (search) => {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(search)) {
      if (value !== undefined) params.set(key, String(value));
    }
    return params.size ? '?' + params.toString() : '';
  },
  defaultPendingComponent: () => <Center mih="60vh"><Loader color="orange" aria-label="Loading workspace" /></Center>,
});

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router;
  }

  interface HistoryState {
    from?: string;
  }
}

export default function App() {
  return <RouterProvider router={router} />;
}
