import { Injectable, Inject } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { randomUUID, randomBytes } from 'crypto';
import { stableUserId } from './user-id';
import { SESSION_STORE, SessionStore, SessionData } from './session.store';
import { GithubService } from '../github/github.service';

@Injectable()
export class AuthService {
  constructor(
    private readonly config: ConfigService,
    @Inject(SESSION_STORE) private readonly sessionStore: SessionStore,
    private readonly github: GithubService,
  ) {}

  getGitHubAuthUrl(): { url: string; state: string } {
    const clientId = this.config.get<string>('GITHUB_OAUTH_CLIENT_ID');
    const callbackUrl = this.config.get<string>('GITHUB_OAUTH_CALLBACK_URL');
    const state = randomBytes(32).toString('hex');

    // GitHub App은 OAuth `scope` 를 쓰지 않는다 — 권한은 App 설정에 고정돼 있고,
    // 사용자 인증은 App 의 "Request user authorization (OAuth)" 로만 열린다.
    // scope 를 실어 보내면 GitHub 가 OAuth App 요청으로 해석해 authorize 화면을
    // 만들지 못한다(404).
    const params = new URLSearchParams({
      client_id: clientId || '',
      redirect_uri:
        callbackUrl || 'http://localhost:8080/v1/auth/github/callback',
      state,
    });

    return {
      url: `https://github.com/login/oauth/authorize?${params.toString()}`,
      state,
    };
  }

  async handleCallback(
    code: string,
  ): Promise<{ sessionId: string; session: SessionData }> {
    // Exchange code for access token
    const tokenResponse = await fetch(
      'https://github.com/login/oauth/access_token',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          client_id: this.config.get('GITHUB_OAUTH_CLIENT_ID'),
          client_secret: this.config.get('GITHUB_OAUTH_CLIENT_SECRET'),
          code,
        }),
      },
    );
    const tokenData = (await tokenResponse.json()) as Record<string, string>;
    if (tokenData.error) {
      throw new Error(
        `GitHub token exchange failed: ${tokenData.error_description}`,
      );
    }

    // Fetch user profile
    const userResponse = await fetch('https://api.github.com/user', {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    });
    // `id` 는 숫자다. 예전 `Record<string, string>` 캐스트는 그 사실을
    // 숨겼고, 그래서 안정된 사용자 식별에 쓸 수 있다는 것도 보이지 않았다.
    const githubUser = (await userResponse.json()) as {
      id?: number;
      login: string;
      name?: string | null;
      email?: string | null;
    };

    // Auto-detect an existing App installation for THIS user (per-user, no hardcoding).
    // Handles the case where the user installed the App earlier, so no install
    // callback fires on this login.
    let installationId: number | null = null;
    try {
      installationId = await this.github.findUserInstallationId(
        tokenData.access_token,
      );
    } catch {
      installationId = null;
    }

    return this.createSession({
      githubLogin: githubUser.login,
      githubUserId: githubUser.id,
      name: githubUser.name || githubUser.login,
      email: githubUser.email || null,
      githubAccessToken: tokenData.access_token,
      installationId,
    });
  }

  /** Dev bypass: create session without GitHub */
  async createDevSession(): Promise<{
    sessionId: string;
    session: SessionData;
  }> {
    return this.createSession({
      githubLogin: 'dev-user',
      name: 'Development User',
      email: 'dev@localhost',
      githubAccessToken: 'dev-token-not-real',
    });
  }

  async getSession(sessionId: string): Promise<SessionData | null> {
    return this.sessionStore.get(sessionId);
  }

  async deleteSession(sessionId: string): Promise<void> {
    await this.sessionStore.delete(sessionId);
  }

  /** Attach a GitHub App installation to an existing session (per-user, never hardcoded). */
  async setInstallation(
    sessionId: string,
    installationId: number,
  ): Promise<void> {
    const session = await this.sessionStore.get(sessionId);
    if (!session) return;
    session.github.appInstalled = true;
    session.github.installationId = installationId;
    const ttl = Math.max(1, Math.floor((session.expiresAt - Date.now()) / 1000));
    await this.sessionStore.set(sessionId, session, ttl);
  }

  /**
   * 사용자 role 결정(3-2) — 하드코딩 제거. 환경변수 기반:
   * ADMIN_GITHUB_LOGINS(콤마구분)에 포함되면 ADMIN, 아니면 DEFAULT_ROLE(기본 REVIEWER).
   */
  private resolveRole(login: string): 'ADMIN' | 'REVIEWER' | 'VIEWER' {
    const admins = (this.config.get<string>('ADMIN_GITHUB_LOGINS') || '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    if (admins.includes(login.toLowerCase())) return 'ADMIN';
    const def = (this.config.get<string>('DEFAULT_ROLE') || 'REVIEWER').toUpperCase();
    return def === 'ADMIN' || def === 'VIEWER'
      ? (def as 'ADMIN' | 'VIEWER')
      : 'REVIEWER';
  }

  private async createSession(params: {
    githubLogin: string;
    /** GitHub 숫자 사용자 ID. 사용자명이 바뀌어도 이 값은 그대로다. */
    githubUserId?: string | number | null;
    name: string;
    email: string | null;
    githubAccessToken: string;
    installationId?: number | null;
  }): Promise<{ sessionId: string; session: SessionData }> {
    const ttl = this.config.get<number>('SESSION_TTL_SECONDS') || 900;
    const sessionId = randomUUID();
    const csrfToken = randomBytes(32).toString('hex');

    const session: SessionData = {
      // **로그인마다 새로 만들지 않는다.** 예전에는 난수였고 세션 수명이
      // 15분이라, 같은 사람이 다시 로그인하면 다른 사람이 됐다. 그 순간
      // 분석 이력을 잃고 레포 목록이 "미분석" 으로 되돌아갔다.
      userId: stableUserId(params.githubUserId, params.githubLogin),
      githubLogin: params.githubLogin,
      name: params.name,
      email: params.email,
      role: this.resolveRole(params.githubLogin),
      github: {
        loginConnected: true,
        appInstalled: params.installationId != null,
        installationId: params.installationId ?? null,
        repoSelection: null,
        installedRepoCount: null,
      },
      githubAccessToken: params.githubAccessToken,
      csrfToken,
      createdAt: Date.now(),
      expiresAt: Date.now() + ttl * 1000,
    };

    await this.sessionStore.set(sessionId, session, ttl);
    return { sessionId, session };
  }
}
