import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createSign } from 'crypto';

export interface GitHubRepo {
  id: number;
  full_name: string;
  default_branch: string;
  updated_at: string;
}

export interface IacRoot {
  path: string;
  fileCount: number;
  hasBackend: boolean;
}

interface InstallationTokenCache {
  token: string;
  expiresAt: number;
}

/**
 * GitHub App integration. All repo access is scoped to a specific installation
 * (the user who installed the App on their own account/repos). No user or repo
 * is ever hardcoded — installationId always comes from the caller's session.
 */
@Injectable()
export class GithubService {
  private tokenCache = new Map<number, InstallationTokenCache>();

  constructor(private readonly config: ConfigService) {}

  getInstallUrl(): string {
    const slug = this.config.get<string>('GITHUB_APP_SLUG');
    return `https://github.com/apps/${slug}/installations/new`;
  }

  private base64url(input: Buffer | string): string {
    return Buffer.from(input)
      .toString('base64')
      .replace(/=/g, '')
      .replace(/\+/g, '-')
      .replace(/\//g, '_');
  }

  private buildAppJwt(): string {
    const appId = this.config.get<string>('GITHUB_APP_ID');
    let pk = this.config.get<string>('GITHUB_APP_PRIVATE_KEY') || '';
    pk = pk.replace(/\\n/g, '\n');
    const now = Math.floor(Date.now() / 1000);
    const header = this.base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
    const payload = this.base64url(
      JSON.stringify({ iat: now - 60, exp: now + 540, iss: appId }),
    );
    const data = `${header}.${payload}`;
    const signer = createSign('RSA-SHA256');
    signer.update(data);
    const sig = this.base64url(signer.sign(pk));
    return `${data}.${sig}`;
  }

  private async getInstallationToken(installationId: number): Promise<string> {
    const cached = this.tokenCache.get(installationId);
    if (cached && cached.expiresAt - 60_000 > Date.now()) return cached.token;
    const jwt = this.buildAppJwt();
    const res = await fetch(
      `https://api.github.com/app/installations/${installationId}/access_tokens`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${jwt}`,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
        },
      },
    );
    if (!res.ok) throw new Error(`installation token failed: ${res.status}`);
    const data = (await res.json()) as { token: string; expires_at: string };
    this.tokenCache.set(installationId, {
      token: data.token,
      expiresAt: new Date(data.expires_at).getTime(),
    });
    return data.token;
  }

  private async ghFetch<T>(installationId: number, path: string): Promise<T> {
    const token = await this.getInstallationToken(installationId);
    const res = await fetch(`https://api.github.com${path}`, {
      headers: {
        Authorization: `token ${token}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
      },
    });
    if (!res.ok) throw new Error(`GitHub API ${path} failed: ${res.status}`);
    return (await res.json()) as T;
  }

  /**
   * Find THIS GitHub App's installation id for the logging-in user, using the
   * user's own OAuth (user-to-server) token. Per-user, nothing hardcoded.
   * Returns null if the user has not installed the App.
   */
  async findUserInstallationId(
    userAccessToken: string,
  ): Promise<number | null> {
    const appSlug = this.config.get<string>('GITHUB_APP_SLUG');
    const res = await fetch(
      'https://api.github.com/user/installations?per_page=100',
      {
        headers: {
          Authorization: `Bearer ${userAccessToken}`,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
        },
      },
    );
    if (!res.ok) return null;
    const data = (await res.json()) as {
      installations?: Array<{ id: number; app_slug: string }>;
    };
    const list = data.installations || [];
    if (list.length === 0) return null;
    const match = list.find((i) => i.app_slug === appSlug);
    return (match || list[0]).id;
  }

  async listInstallationRepos(installationId: number): Promise<GitHubRepo[]> {
    const data = await this.ghFetch<{ repositories: GitHubRepo[] }>(
      installationId,
      '/installation/repositories?per_page=100',
    );
    return data.repositories;
  }

  async listBranches(
    installationId: number,
    fullName: string,
  ): Promise<Array<{ name: string }>> {
    return this.ghFetch<Array<{ name: string }>>(
      installationId,
      `/repos/${fullName}/branches?per_page=100`,
    );
  }

  async detectIacRoots(
    installationId: number,
    fullName: string,
    branch: string,
  ): Promise<IacRoot[]> {
    const tree = await this.ghFetch<{
      tree: Array<{ path: string; type: string }>;
    }>(installationId, `/repos/${fullName}/git/trees/${branch}?recursive=1`);
    const dirs = new Map<string, { fileCount: number; hasBackend: boolean }>();
    for (const entry of tree.tree) {
      if (entry.type !== 'blob' || !entry.path.endsWith('.tf')) continue;
      const idx = entry.path.lastIndexOf('/');
      const dir = idx === -1 ? '/' : '/' + entry.path.slice(0, idx);
      const base = idx === -1 ? entry.path : entry.path.slice(idx + 1);
      const cur = dirs.get(dir) || { fileCount: 0, hasBackend: false };
      cur.fileCount += 1;
      if (base === 'backend.tf') cur.hasBackend = true;
      dirs.set(dir, cur);
    }
    return [...dirs.entries()]
      .map(([path, v]) => ({ path, fileCount: v.fileCount, hasBackend: v.hasBackend }))
      .sort((a, b) => a.path.localeCompare(b.path));
  }

  /** Resolve a branch to its HEAD commit SHA. Returns null if the branch is not found. */
  async resolveCommit(
    installationId: number,
    fullName: string,
    branch: string,
  ): Promise<string | null> {
    try {
      const data = await this.ghFetch<{ commit: { sha: string } }>(
        installationId,
        `/repos/${fullName}/branches/${encodeURIComponent(branch)}`,
      );
      return data.commit.sha;
    } catch {
      return null;
    }
  }

  /** Fetch all *.tf file contents (under rootPath if given) at a ref. */
  async fetchTerraformFiles(
    installationId: number,
    fullName: string,
    ref: string,
    rootPath?: string | null,
  ): Promise<Array<{ path: string; content: string }>> {
    const tree = await this.ghFetch<{
      tree: Array<{ path: string; type: string; sha: string }>;
    }>(installationId, `/repos/${fullName}/git/trees/${ref}?recursive=1`);
    const prefix =
      rootPath && rootPath !== '/'
        ? rootPath.replace(/^\//, '').replace(/\/$/, '') + '/'
        : '';
    const targets = tree.tree.filter(
      (e) =>
        e.type === 'blob' &&
        e.path.endsWith('.tf') &&
        (prefix === '' || e.path.startsWith(prefix)),
    );
    const files: Array<{ path: string; content: string }> = [];
    for (const t of targets) {
      const blob = await this.ghFetch<{ content: string; encoding: string }>(
        installationId,
        `/repos/${fullName}/git/blobs/${t.sha}`,
      );
      const content =
        blob.encoding === 'base64'
          ? Buffer.from(blob.content, 'base64').toString('utf-8')
          : blob.content;
      files.push({ path: t.path, content });
    }
    return files;
  }
}
