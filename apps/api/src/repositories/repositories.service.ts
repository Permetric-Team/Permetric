import { Injectable, NotFoundException, Inject } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { GithubService, GitHubRepo } from '../github/github.service';
import {
  SESSION_STORE,
  SessionStore,
  SessionData,
} from '../auth/session.store';
import { AnalysesService } from '../analyses/analyses.service';
import { repoAnalysisView } from './last-analysis';

export interface RepositoryDto {
  id: string;
  fullName: string;
  defaultBranch: string;
  updatedAt: string;
  isAnalyzable: 'true' | 'false' | 'unknown';
  analyzabilityCheckedAt: string | null;
  lastAnalysis: { status: string; analyzedAt: string | null };
}

/** Dev-mode mock repos simulating Terraform repos with IAM threats */
const DEV_MOCK_REPOS: GitHubRepo[] = [
  {
    // 시연 시나리오의 분석 대상 — Flowdesk 서비스 인프라.
    id: 900000,
    full_name: 'flowdesk-hq/flowdesk-infrastructure',
    default_branch: 'main',
    updated_at: '2026-08-28T10:15:00Z',
  },
  {
    id: 900001,
    full_name: 'acme-corp/infra-aws-production',
    default_branch: 'main',
    updated_at: '2026-07-10T08:30:00Z',
  },
  {
    id: 900002,
    full_name: 'acme-corp/terraform-iam-roles',
    default_branch: 'main',
    updated_at: '2026-07-09T14:22:00Z',
  },
  {
    id: 900003,
    full_name: 'acme-corp/data-platform-infra',
    default_branch: 'develop',
    updated_at: '2026-07-08T11:05:00Z',
  },
  {
    id: 900004,
    full_name: 'acme-corp/k8s-cluster-aws',
    default_branch: 'main',
    updated_at: '2026-07-07T09:45:00Z',
  },
  {
    id: 900005,
    full_name: 'acme-corp/lambda-api-gateway',
    default_branch: 'main',
    updated_at: '2026-07-05T16:30:00Z',
  },
  {
    id: 900006,
    full_name: 'acme-corp/cross-account-access',
    default_branch: 'main',
    updated_at: '2026-07-03T20:12:00Z',
  },
];

const DEV_MOCK_BRANCHES: Record<number, string[]> = {
  900000: ['main', 'feature/least-privilege-ci', 'chore/cleanup-legacy'],
  900001: ['main', 'staging', 'feature/add-rds', 'hotfix/iam-policy'],
  900002: ['main', 'refactor/least-privilege', 'feature/sso-roles'],
  900003: ['develop', 'main', 'feature/glue-permissions', 'release/v2'],
  900004: ['main', 'feature/irsa-migration', 'fix/node-role-scope'],
  900005: ['main', 'feature/authorizer-role', 'staging'],
  900006: ['main', 'audit/trust-policies', 'feature/org-access'],
};

const DEV_MOCK_IAC_ROOTS: Record<number, Array<{ path: string; fileCount: number; hasBackend: boolean }>> = {
  900000: [{ path: '/', fileCount: 7, hasBackend: true }],
  900001: [
    { path: '/environments/prod', fileCount: 12, hasBackend: true },
    { path: '/environments/staging', fileCount: 9, hasBackend: true },
    { path: '/modules/iam', fileCount: 5, hasBackend: false },
  ],
  900002: [{ path: '/', fileCount: 8, hasBackend: true }],
  900003: [
    { path: '/glue', fileCount: 6, hasBackend: true },
    { path: '/redshift', fileCount: 4, hasBackend: true },
  ],
  900004: [{ path: '/', fileCount: 15, hasBackend: true }],
  900005: [{ path: '/', fileCount: 7, hasBackend: true }],
  900006: [
    { path: '/org-admin', fileCount: 4, hasBackend: true },
    { path: '/workload-accounts', fileCount: 6, hasBackend: true },
    { path: '/security-audit', fileCount: 3, hasBackend: false },
  ],
};

const DEV_MOCK_ANALYSIS_STATUS: Record<number, { status: string; analyzedAt: string | null }> = {
  900000: { status: 'NONE', analyzedAt: null },
  900001: { status: 'VULNERABLE', analyzedAt: '2026-07-10T09:00:00Z' },
  900002: { status: 'VULNERABLE', analyzedAt: '2026-07-09T15:00:00Z' },
  900003: { status: 'REVIEW', analyzedAt: '2026-07-08T12:00:00Z' },
  900004: { status: 'REVIEW', analyzedAt: '2026-07-07T10:00:00Z' },
  900005: { status: 'SAFE', analyzedAt: '2026-07-05T17:00:00Z' },
  900006: { status: 'VULNERABLE', analyzedAt: '2026-07-03T21:00:00Z' },
};

@Injectable()
export class RepositoriesService {
  private readonly devMode: boolean;

  constructor(
    private readonly github: GithubService,
    private readonly config: ConfigService,
    @Inject(SESSION_STORE) private readonly sessionStore: SessionStore,
    private readonly analyses: AnalysesService,
  ) {
    this.devMode = this.config.get('DEV_BYPASS_AUTH') === 'true';
  }

  /**
   * Lazily detect an existing GitHub App installation for the logged-in user
   * and persist it to the session. Covers sessions created before the App was
   * installed, so the user does not need to log out and back in. Per-user,
   * nothing hardcoded — the installation comes from the user's own token.
   */
  private async ensureInstallation(
    session: SessionData,
    sessionId: string,
  ): Promise<void> {
    if (session.github.installationId) return;
    const token = session.githubAccessToken;
    if (!token || token === 'dev-token-not-real') return;
    let installationId: number | null = null;
    try {
      installationId = await this.github.findUserInstallationId(token);
    } catch {
      installationId = null;
    }
    if (installationId != null) {
      session.github.installationId = installationId;
      session.github.appInstalled = true;
      const ttl = Math.max(
        1,
        Math.floor((session.expiresAt - Date.now()) / 1000),
      );
      await this.sessionStore.set(sessionId, session, ttl);
    }
  }

  /**
   * 레포 하나를 목록 항목으로.
   *
   * `userId` 를 받는 이유: 분석 이력은 **사람마다 다르다.** 예전에는
   * 개발용 하드코딩표만 보고 판단해서, 실제 레포는 몇 번을 분석하든
   * 영원히 "미분석 · 확인 필요" 로 떴다.
   */
  private toDto(r: GitHubRepo, userId: string): RepositoryDto {
    const id = `repo_${r.id}`;

    // 개발용 목 레포는 이력이 있을 리 없으므로 표를 그대로 쓴다.
    const devAnalysis = DEV_MOCK_ANALYSIS_STATUS[r.id];
    if (devAnalysis) {
      return {
        id,
        fullName: r.full_name,
        defaultBranch: r.default_branch,
        updatedAt: r.updated_at,
        isAnalyzable: 'true',
        analyzabilityCheckedAt: r.updated_at,
        lastAnalysis: devAnalysis,
      };
    }

    const view = repoAnalysisView(
      { id, fullName: r.full_name },
      this.analyses.analysisIndex(),
      userId,
    );
    return {
      id,
      fullName: r.full_name,
      defaultBranch: r.default_branch,
      updatedAt: r.updated_at,
      ...view,
    };
  }

  private isDevSession(session: SessionData): boolean {
    return this.devMode && session.githubAccessToken === 'dev-token-not-real';
  }

  async list(
    session: SessionData,
    sessionId: string,
    opts: { sort: 'updatedAt' | 'name'; q?: string },
  ) {
    // Dev mode: return mock repos with threat data
    if (this.isDevSession(session)) {
      let items = DEV_MOCK_REPOS.map((r) => this.toDto(r, session.userId));
      if (opts.q) {
        const needle = opts.q.toLowerCase();
        items = items.filter((r) => r.fullName.toLowerCase().includes(needle));
      }
      items.sort((a, b) =>
        opts.sort === 'name'
          ? a.fullName.localeCompare(b.fullName)
          : b.updatedAt.localeCompare(a.updatedAt),
      );
      return { items, nextCursor: null, installState: 'installed' as const };
    }

    await this.ensureInstallation(session, sessionId);
    const installationId = session.github.installationId;
    if (!installationId) {
      return {
        items: [],
        nextCursor: null,
        installState: session.github.appInstalled ? 'installed' : 'none',
      };
    }
    let items = (await this.github.listInstallationRepos(installationId)).map(
      (r) => this.toDto(r, session.userId),
    );
    if (opts.q) {
      const needle = opts.q.toLowerCase();
      items = items.filter((r) => r.fullName.toLowerCase().includes(needle));
    }
    items.sort((a, b) =>
      opts.sort === 'name'
        ? a.fullName.localeCompare(b.fullName)
        : b.updatedAt.localeCompare(a.updatedAt),
    );
    const installState =
      session.github.repoSelection === 'selected'
        ? 'selected_partial'
        : 'installed';
    return { items, nextCursor: null, installState };
  }

  private async resolve(
    session: SessionData,
    sessionId: string,
    id: string,
  ): Promise<{
    installationId: number;
    fullName: string;
    defaultBranch: string;
  }> {
    await this.ensureInstallation(session, sessionId);
    const installationId = session.github.installationId;
    if (!installationId) {
      throw new NotFoundException({
        code: 'REPO_NOT_FOUND',
        detail: 'No GitHub App installation for this session',
      });
    }
    const repos = await this.github.listInstallationRepos(installationId);
    const match = repos.find((r) => `repo_${r.id}` === id);
    if (!match) {
      throw new NotFoundException({
        code: 'REPO_NOT_FOUND',
        detail: 'Repository not accessible to this installation',
      });
    }
    return {
      installationId,
      fullName: match.full_name,
      defaultBranch: match.default_branch,
    };
  }

  async branches(session: SessionData, sessionId: string, id: string) {
    // Dev mode: return mock branches
    if (this.isDevSession(session)) {
      const repoNumId = parseInt(id.replace('repo_', ''), 10);
      const mockBranches = DEV_MOCK_BRANCHES[repoNumId];
      if (!mockBranches) {
        throw new NotFoundException({ code: 'REPO_NOT_FOUND', detail: 'Dev repo not found' });
      }
      const mockRepo = DEV_MOCK_REPOS.find((r) => r.id === repoNumId);
      return {
        items: mockBranches.map((name) => ({
          name,
          isDefault: name === mockRepo?.default_branch,
        })),
      };
    }

    const { installationId, fullName, defaultBranch } = await this.resolve(
      session,
      sessionId,
      id,
    );
    const branches = await this.github.listBranches(installationId, fullName);
    return {
      items: branches.map((b) => ({
        name: b.name,
        isDefault: b.name === defaultBranch,
      })),
    };
  }

  async iacRoots(session: SessionData, sessionId: string, id: string) {
    // Dev mode: return mock IaC roots
    if (this.isDevSession(session)) {
      const repoNumId = parseInt(id.replace('repo_', ''), 10);
      const mockRoots = DEV_MOCK_IAC_ROOTS[repoNumId];
      if (!mockRoots) {
        throw new NotFoundException({ code: 'REPO_NOT_FOUND', detail: 'Dev repo not found' });
      }
      return {
        roots: mockRoots,
        unsupportedDetected: repoNumId === 900004 ? ['Helm'] : [],
        single: mockRoots.length <= 1,
      };
    }

    const { installationId, fullName, defaultBranch } = await this.resolve(
      session,
      sessionId,
      id,
    );
    const roots = await this.github.detectIacRoots(
      installationId,
      fullName,
      defaultBranch,
    );
    return { roots, unsupportedDetected: [], single: roots.length <= 1 };
  }
}
