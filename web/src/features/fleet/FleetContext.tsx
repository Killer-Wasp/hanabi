import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { api } from '../../api/client';
import { useAuth } from '../../auth/AuthContext';
import type { AgentSummary } from '../../api/types';
import { recordThroughput, type ThroughputHistory } from './history';

interface FleetContextValue {
  agents: AgentSummary[];
  throughput: ThroughputHistory;
  loading: boolean;
  error: string | null;
  refresh: () => Promise<void>;
}

const FleetContext = createContext<FleetContextValue | null>(null);

export function FleetProvider({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  const [agents, setAgents] = useState<AgentSummary[]>([]);
  const [throughput, setThroughput] = useState<ThroughputHistory>(() => new Map());
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    if (!user) {
      setAgents([]);
      setLoading(false);
      return;
    }
    try {
      const snapshot = await api.agents();
      setAgents(snapshot);
      setThroughput((history) => recordThroughput(history, snapshot));
      setError(null);
    } catch (reason) {
      if (reason instanceof Error && reason.name === 'AbortError') return;
      setError(reason instanceof Error ? reason.message : 'Fleet refresh failed.');
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    if (!user) {
      setAgents([]);
      setLoading(false);
      return;
    }
    setLoading(true);
    void refresh();
    const interval = window.setInterval(() => void refresh(), 8000);
    const stream = new EventSource('/api/v1/stream/events');
    stream.addEventListener('open', () => void refresh());
    stream.addEventListener('agent_status', () => void refresh());
    stream.onerror = () => setError('Live updates paused. Fleet data will continue to refresh periodically.');
    return () => {
      window.clearInterval(interval);
      stream.close();
    };
  }, [user, refresh]);

  const value = useMemo(() => ({ agents, throughput, loading, error, refresh }), [agents, throughput, loading, error, refresh]);
  return <FleetContext.Provider value={value}>{children}</FleetContext.Provider>;
}

export function useFleet(): FleetContextValue {
  const context = useContext(FleetContext);
  if (!context) throw new Error('useFleet must be used inside FleetProvider.');
  return context;
}
