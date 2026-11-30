import { create } from 'zustand';

interface GitHubInfo {
  loginConnected: boolean;
  appInstalled: boolean;
  installationId: number | null;
  repoSelection: string | null;
  installedRepoCount: number | null;
}

interface User {
  id: string;
  githubLogin: string;
  name: string;
  email: string | null;
  role: string;
  github: GitHubInfo;
  createdAt: string;
}

interface AuthState {
  user: User | null;
  csrfToken: string | null;
  expiresIn: number | null;
  isLoading: boolean;
  error: string | null;
  setSession: (user: User, csrfToken: string, expiresIn: number) => void;
  clearAuth: () => void;
  setLoading: (loading: boolean) => void;
  setError: (error: string | null) => void;
}

export const useAuthStore = create<AuthState>((set) => ({
  user: null,
  csrfToken: null,
  expiresIn: null,
  isLoading: true, // True initially, until session bootstrap completes
  error: null,
  setSession: (user, csrfToken, expiresIn) =>
    set({ user, csrfToken, expiresIn, isLoading: false, error: null }),
  clearAuth: () =>
    set({
      user: null,
      csrfToken: null,
      expiresIn: null,
      isLoading: false,
    }),
  setLoading: (isLoading) => set({ isLoading }),
  setError: (error) => set({ error, isLoading: false }),
}));
