import { useEffect, type ReactNode } from 'react';
import { useLocation, useRouter } from '@tanstack/react-router';
import { useAuth } from './AuthContext';

export function ProtectedRoute({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  const href = useLocation({ select: (location) => location.href });
  const router = useRouter();

  useEffect(() => {
    if (!user && router.state.location.pathname !== '/login') {
      router.history.replace('/login', { from: href });
    }
  }, [user, href, router]);

  return user ? children : null;
}
