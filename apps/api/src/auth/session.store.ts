export const SESSION_STORE = Symbol('SESSION_STORE');

export interface SessionData {
  userId: string;
  githubLogin: string;
  name: string;
  email: string | null;
  role: 'ADMIN' | 'REVIEWER' | 'VIEWER';
  github: {
    loginConnected: boolean;
    appInstalled: boolean;
    installationId: number | null;
    repoSelection: string | null;
    installedRepoCount: number | null;
  };
  githubAccessToken: string; // Never exposed to browser
  csrfToken: string;
  createdAt: number;
  expiresAt: number;
}

export interface SessionStore {
  get(sessionId: string): Promise<SessionData | null>;
  set(sessionId: string, data: SessionData, ttlSeconds: number): Promise<void>;
  delete(sessionId: string): Promise<void>;
  deleteByUser(userId: string): Promise<void>;
}
