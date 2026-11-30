import { useQuery } from '@tanstack/react-query';
import { useEffect } from 'react';
import { apiClient } from '../api/client';
import { useAuthStore } from '../store/auth-store';

interface SessionResponse {
  user: {
    id: string;
    githubLogin: string;
    name: string;
    email: string | null;
    role: string;
    github: {
      loginConnected: boolean;
      appInstalled: boolean;
      installationId: number | null;
      repoSelection: string | null;
      installedRepoCount: number | null;
    };
    createdAt: string;
  };
  csrfToken: string;
  expiresIn: number;
}

export function useSessionBootstrap() {
  const { setSession, clearAuth, setLoading } = useAuthStore();

  const query = useQuery({
    queryKey: ['session'],
    queryFn: () => apiClient<SessionResponse>('/v1/auth/session'),
    retry: false,
    staleTime: 5 * 60 * 1000, // 5 min — allows refresh after app install/session changes
  });

  useEffect(() => {
    if (query.data) {
      setSession(
        query.data.user,
        query.data.csrfToken,
        query.data.expiresIn,
      );
    } else if (query.isError) {
      clearAuth();
    } else if (query.isLoading) {
      setLoading(true);
    }
  }, [query.data, query.isError, query.isLoading, setSession, clearAuth, setLoading]);

  return query;
}
