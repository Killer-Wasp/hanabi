import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { useRouter } from '@tanstack/react-router';
import { ApiError, api, setSessionExpiryHandler } from '../api/client';
import type { DashboardUser } from '../api/types';

interface AuthContextValue {
  user: DashboardUser | null;
  loading: boolean;
  error: string | null;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  updateUser: (user: DashboardUser) => void;
  clearSession: () => void;
  reload: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<DashboardUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const router = useRouter();

  const reload = useCallback(async () => {
    setLoading(true);
    try {
      setUser(await api.session());
      setError(null);
    } catch (reason) {
      setUser(null);
      setError(reason instanceof ApiError && reason.status === 401 ? null : reason instanceof Error ? reason.message : 'Unable to check sign-in.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  useEffect(() => {
    setSessionExpiryHandler(() => setUser(null));
    return () => setSessionExpiryHandler(() => undefined);
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const nextUser = await api.login(email, password);
    setUser(nextUser);
    setError(null);
    const from = router.state.location.state.from;
    const target = new URL(typeof from === 'string' && from.startsWith('/') && !from.startsWith('//') ? from : '/', window.location.origin);
    router.history.replace(
      target.origin === window.location.origin && target.pathname !== '/login'
        ? target.pathname + target.search + target.hash
        : '/',
    );
  }, [router]);

  const logout = useCallback(async () => {
    await api.logout();
    router.history.replace('/login');
    setUser(null);
  }, [router]);

  const clearSession = useCallback(() => {
    router.history.replace('/login');
    setUser(null);
  }, [router]);

  const value = useMemo(() => ({ user, loading, error, login, logout, updateUser: setUser, clearSession, reload }), [user, loading, error, login, logout, clearSession, reload]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) throw new Error('useAuth must be used inside AuthProvider.');
  return context;
}
