import {
  Injectable,
  ForbiddenException,
  NotFoundException,
  ConflictException,
  UnprocessableEntityException,
  MessageEvent,
  HttpException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { ReplaySubject, Observable, of } from 'rxjs';
import { spawn, ChildProcess } from 'child_process';
import { FLOWDESK_TF } from './dev-fixture-flowdesk';
import { mkdtemp, writeFile, mkdir, readFile, rm } from 'fs/promises';
import { existsSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { randomBytes, createHash } from 'crypto';
import { GithubService } from '../github/github.service';
import { CloudTrailService } from '../cloudtrail/cloudtrail.service';
import { SessionData } from '../auth/session.store';
import { AnalysisRequestDto } from './analysis.dto';
import { ChatRequestDto } from './chat.dto';
import { AnalysisStore } from './analysis.store';
import { analyzerErrorMessage } from './analyzer-error';
import { resolveUsageEvidence } from './usage-evidence';
import { projectAttackGraph, projectChokepoints, PATH_DEFINITION_VERSION } from './attack-paths';
import {
  ChatWorkerService,
  WorkerEvent,
} from './chat-worker.service';
import {
  checkedStaleness,
  stalenessBlocker,
  unknownStaleness,
  type Staleness,
} from './staleness';

/** 대화용 분석 본문을 몇 개까지 들고 있을지. 분석 1건은 수 MB 가 될 수 있다. */
const CHAT_ANALYSIS_CACHE_MAX = 8;

/** Dev mock repo metadata (mirrored from repositories.service) */
const DEV_REPOS: Record<string, { fullName: string; branches: string[] }> = {
  repo_900000: { fullName: 'flowdesk-hq/flowdesk-infrastructure', branches: ['main', 'feature/least-privilege-ci', 'chore/cleanup-legacy'] },
  repo_900001: { fullName: 'acme-corp/infra-aws-production', branches: ['main', 'staging', 'feature/add-rds', 'hotfix/iam-policy'] },
  repo_900002: { fullName: 'acme-corp/terraform-iam-roles', branches: ['main', 'refactor/least-privilege', 'feature/sso-roles'] },
  repo_900003: { fullName: 'acme-corp/data-platform-infra', branches: ['develop', 'main', 'feature/glue-permissions', 'release/v2'] },
  repo_900004: { fullName: 'acme-corp/k8s-cluster-aws', branches: ['main', 'feature/irsa-migration', 'fix/node-role-scope'] },
  repo_900005: { fullName: 'acme-corp/lambda-api-gateway', branches: ['main', 'feature/authorizer-role', 'staging'] },
  repo_900006: { fullName: 'acme-corp/cross-account-access', branches: ['main', 'audit/trust-policies', 'feature/org-access'] },
};

type Status =
  | 'FETCHING'
  | 'PARSING'
  | 'LOG_INGEST'
  | 'GRAPH_BUILD'
  | 'DETECTION'
  | 'EVIDENCE'
  | 'COMPLETED'
  | 'FAILED'
  | 'UNSUPPORTED'
  | 'CANCELED';

interface AnalysisRecord {
  id: string;
  userId: string;
  installationId: number;
  repository: string;
  repositoryId: string;
  branch: string;
  commitSha: string;
  mode: string;
  rootPath: string | null;
  /** 분석 생성(진단 수행) 시각. ISMS-P 보고서의 analyzedAt 등 표시용 메타데이터. */
  createdAt: string;
  status: Status;
  progress: number;
  summary: Record<string, unknown>;
  capabilities: Record<string, boolean>;
  failedStage: Status | null;
  failedReason: string | null;
  report: unknown | null;
  findings: Array<Record<string, unknown>>;
  events$: ReplaySubject<MessageEvent>;
  seq: number;
  cloudtrailUploadId: string | null;
  usage: object | null;
  canceled: boolean;
  proc: ChildProcess | null;
  triage: Record<string, string>; // findingId → none|reviewed|snoozed|dismissed (3.4)
  // 신선도(7.1.1) 캐시 — GitHub HEAD 조회 결과를 짧게 캐싱해 폴링마다 API를 때리지 않는다.
  staleCheck?: { at: number } & Staleness;
}

/**
 * Runs a selected repo through the deterministic Python analyzer and streams
 * staged progress over SSE. Repo access is always scoped to the session's
 * GitHub App installation — no user or repo is hardcoded.
 */
@Injectable()
export class AnalysesService {
  private store = new Map<string, AnalysisRecord>();

  /**
   * 대화용 분석 본문 캐시. 완료된 분석은 불변이므로 무효화가 필요 없다.
   * 삽입 순서 LRU — Map 은 삽입 순서를 보존한다.
   */
  private chatAnalysisCache = new Map<string, unknown>();

  constructor(
    private readonly github: GithubService,
    private readonly config: ConfigService,
    private readonly cloudtrail: CloudTrailService,
    private readonly persistStore: AnalysisStore,
    private readonly chatWorkers: ChatWorkerService,
  ) {
    this.hydrate();
  }

  /** 부팅 시 SQLite에 저장된 완료·종료 분석을 인메모리 store로 복원(Phase 1-1). */
  private hydrate(): void {
    for (const a of this.persistStore.all()) {
      // 실행 중 상태(SSE 스트림·프로세스 핸들)는 저장 대상이 아니므로 재구성.
      const events$ = new ReplaySubject<MessageEvent>(1000);
      events$.complete(); // 종료된 분석 — 스트림은 즉시 완료 상태
      this.store.set(a.id, {
        id: a.id,
        userId: a.userId,
        installationId: a.installationId,
        repository: a.repository,
        repositoryId: a.repositoryId,
        branch: a.branch,
        commitSha: a.commitSha,
        mode: a.mode,
        rootPath: a.rootPath,
        createdAt: a.createdAt,
        status: a.status as Status,
        progress: a.progress,
        summary: a.report ? this.summarize(a.report) : a.summary,
        capabilities: a.capabilities,
        failedStage: (a.failedStage as Status) ?? null,
        failedReason: a.failedReason,
        report: a.report,
        findings: a.findings,
        events$,
        seq: 0,
        cloudtrailUploadId: a.cloudtrailUploadId,
        usage: a.usage,
        canceled: false,
        proc: null,
        triage: a.triage ?? {},
      });
    }
  }

  /**
   * 레포 목록이 "이 레포 분석한 적 있나" 를 물을 때 쓰는 **최소 뷰**.
   *
   * 원천은 **인메모리 store** 다. `AnalysisStore`(SQLite)를 직접 읽으면
   * 안 된다 — `better-sqlite3` 가 빌드되지 않은 환경에서는 그 저장소가
   * 통째로 비어 있고(`all()` 이 `[]`), 방금 끝난 분석조차 보이지 않는다.
   * 실제로 그래서 분석을 마치고 돌아와도 목록이 "미분석" 이었다.
   *
   * 인메모리 store 는 부팅 때 SQLite 에서 복원되고(`hydrate`) 이후 모든
   * 분석이 여기에 들어오므로, 어떤 환경에서도 최신이다.
   */
  analysisIndex(): Array<{
    userId: string;
    repositoryId: string;
    repository: string;
    status: string;
    summary: Record<string, unknown>;
    createdAt: string;
    updatedAt: string;
  }> {
    return [...this.store.values()].map((r) => ({
      userId: r.userId,
      repositoryId: r.repositoryId,
      repository: r.repository,
      status: r.status,
      summary: r.summary || {},
      createdAt: r.createdAt,
      // 인메모리 레코드에는 갱신 시각이 따로 없다. 생성 시각이 곧 순서다.
      updatedAt: r.createdAt,
    }));
  }

  /** 완료·종료된 분석을 SQLite에 저장(직렬화 가능한 필드만). */
  private persist(rec: AnalysisRecord): void {
    // A fetch/process callback may finish after account deletion. Never recreate
    // a row that purgeUser has already removed from the active store.
    if (this.store.get(rec.id) !== rec) return;
    const now = new Date().toISOString();
    this.persistStore.upsert({
      id: rec.id,
      userId: rec.userId,
      installationId: rec.installationId,
      repository: rec.repository,
      repositoryId: rec.repositoryId,
      branch: rec.branch,
      commitSha: rec.commitSha,
      mode: rec.mode,
      rootPath: rec.rootPath,
      status: rec.status,
      progress: rec.progress,
      summary: rec.summary,
      capabilities: rec.capabilities,
      failedStage: rec.failedStage,
      failedReason: rec.failedReason,
      report: rec.report,
      findings: rec.findings,
      cloudtrailUploadId: rec.cloudtrailUploadId,
      usage: rec.usage,
      triage: rec.triage,
      createdAt: rec.createdAt,
      updatedAt: now,
    });
  }

  /** RUNTIME_ENHANCED: resolve normalized CloudTrail usage for the session's upload. */
  private resolveUsage(
    session: SessionData,
    req: AnalysisRequestDto,
  ): object | null {
    if (req.mode !== 'RUNTIME_ENHANCED') return null;
    if (!req.cloudtrailUploadId) {
      throw new UnprocessableEntityException({
        code: 'CLOUDTRAIL_REQUIRED',
        detail: 'RUNTIME_ENHANCED requires cloudtrailUploadId',
      });
    }
    const usage = this.cloudtrail.getUsageForAnalysis(
      session.userId,
      req.cloudtrailUploadId,
    );
    if (!usage) {
      throw new UnprocessableEntityException({
        code: 'CLOUDTRAIL_NOT_READY',
        detail: 'CloudTrail 업로드가 PARSED 상태가 아니거나 접근 불가합니다.',
      });
    }
    return usage;
  }

  private isDevSession(session: SessionData): boolean {
    return (
      this.config.get('DEV_BYPASS_AUTH') === 'true' &&
      session.githubAccessToken === 'dev-token-not-real'
    );
  }

  async create(session: SessionData, req: AnalysisRequestDto) {
    // Dev mode: skip GitHub API, use mock data and run analyzer with sample .tf
    if (this.isDevSession(session)) {
      return this.createDev(session, req);
    }

    const installationId = session.github.installationId;
    if (!installationId) {
      throw new ForbiddenException({
        code: 'REPO_ACCESS_REVOKED',
        detail: 'No GitHub App installation for this session',
      });
    }
    const repos = await this.github.listInstallationRepos(installationId);
    const match = repos.find((r) => `repo_${r.id}` === req.repositoryId);
    if (!match) {
      throw new NotFoundException({
        code: 'REPO_NOT_FOUND',
        detail: 'Repository not accessible to this installation',
      });
    }
    const fullName = match.full_name;
    const commit =
      req.commitSha ||
      (await this.github.resolveCommit(installationId, fullName, req.branch));
    if (!commit) {
      throw new UnprocessableEntityException({
        code: 'BRANCH_NOT_FOUND',
        detail: `Branch ${req.branch} not found`,
      });
    }
    const roots = await this.github.detectIacRoots(
      installationId,
      fullName,
      commit,
    );
    if (roots.length === 0) {
      throw new UnprocessableEntityException({
        code: 'UNSUPPORTED_IAC',
        detail: 'No Terraform (*.tf) files found in this repository',
      });
    }
    if (roots.length > 1 && !req.rootPath) {
      throw new ConflictException({
        code: 'ROOT_SELECTION_REQUIRED',
        detail: 'Multiple Terraform roots found; select one',
      });
    }

    const usage = this.resolveUsage(session, req);
    const id = 'ana_' + randomBytes(8).toString('hex');
    const rec: AnalysisRecord = {
      id,
      userId: session.userId,
      installationId,
      repository: fullName,
      repositoryId: req.repositoryId,
      branch: req.branch,
      commitSha: commit,
      mode: req.mode,
      rootPath: req.rootPath ?? (roots.length === 1 ? roots[0].path : null),
      createdAt: new Date().toISOString(),
      status: 'FETCHING',
      progress: 0,
      summary: {},
      capabilities: this.caps(req.mode),
      failedStage: null,
      failedReason: null,
      report: null,
      findings: [],
      events$: new ReplaySubject<MessageEvent>(1000),
      seq: 0,
      cloudtrailUploadId: req.cloudtrailUploadId ?? null,
      usage,
      canceled: false,
      proc: null,
      triage: {},
    };
    this.store.set(id, rec);
    void this.run(rec);
    return {
      analysisId: id,
      status: 'FETCHING' as Status,
      resolvedCommitSha: commit,
      idempotent: false,
    };
  }

  /** Dev-mode analysis: validate against mock repos, generate sample .tf, run analyzer */
  private async createDev(session: SessionData, req: AnalysisRequestDto) {
    const devRepo = DEV_REPOS[req.repositoryId];
    if (!devRepo) {
      throw new NotFoundException({
        code: 'REPO_NOT_FOUND',
        detail: 'Dev repository not found',
      });
    }
    if (!devRepo.branches.includes(req.branch)) {
      throw new UnprocessableEntityException({
        code: 'BRANCH_NOT_FOUND',
        detail: `Branch ${req.branch} not found`,
      });
    }
    // 시연 화면에서 실제 커밋처럼 읽히도록 40자 hex 그대로 쓴다(dev_ 접두사 없음).
    const commit = randomBytes(20).toString('hex');
    const usage = this.resolveUsage(session, req);
    const id = 'ana_' + randomBytes(8).toString('hex');
    const rec: AnalysisRecord = {
      id,
      userId: session.userId,
      installationId: 0,
      repository: devRepo.fullName,
      repositoryId: req.repositoryId,
      branch: req.branch,
      commitSha: commit,
      mode: req.mode,
      rootPath: req.rootPath ?? '/',
      createdAt: new Date().toISOString(),
      status: 'FETCHING',
      progress: 0,
      summary: {},
      capabilities: this.caps(req.mode),
      failedStage: null,
      failedReason: null,
      report: null,
      findings: [],
      events$: new ReplaySubject<MessageEvent>(1000),
      seq: 0,
      cloudtrailUploadId: req.cloudtrailUploadId ?? null,
      usage,
      canceled: false,
      proc: null,
      triage: {},
    };
    this.store.set(id, rec);
    void this.runDev(rec);
    return {
      analysisId: id,
      status: 'FETCHING' as Status,
      resolvedCommitSha: commit,
      idempotent: false,
    };
  }

  private caps(mode: string): Record<string, boolean> {
    const runtime = mode === 'RUNTIME_ENHANCED';
    return {
      unusedPermissionDetection: runtime,
      blastRadiusActualUsage: runtime,
      usageWeightedRiskScore: runtime,
      staticOverPrivilegeEstimate: true,
    };
  }

  private emit(rec: AnalysisRecord, type: string, data: object): void {
    rec.seq += 1;
    rec.events$.next({ type, data, id: String(rec.seq) });
  }

  private stage(rec: AnalysisRecord, s: Status, p: number): void {
    rec.status = s;
    rec.progress = p;
    this.emit(rec, 'stage', { stage: s, progress: p });
  }

  private analyzerRoot(): string {
    const env = this.config.get<string>('ANALYZER_ROOT');
    if (env) return env;
    let dir = __dirname;
    for (let i = 0; i < 8; i += 1) {
      if (existsSync(join(dir, 'analyzer', '__main__.py'))) return dir;
      const parent = dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
    return join(process.cwd(), '..', '..');
  }

  private runPython(
    rec: AnalysisRecord,
    repoDir: string,
    reportPath: string,
    name: string,
    usagePath?: string,
  ): Promise<void> {
    const root = this.analyzerRoot();
    const py = this.config.get<string>('PYTHON_BIN') || 'python';
    const args = ['-m', 'analyzer', repoDir, '-o', reportPath, '--name', name];
    if (usagePath) args.push('--usage', usagePath);
    return new Promise<void>((resolve, reject) => {
      const proc = spawn(py, args, { cwd: root });
      if (rec) rec.proc = proc;
      let err = '';
      proc.stderr.on('data', (d: Buffer) => {
        err += d.toString();
      });
      proc.on('error', (e) => {
        if (rec) rec.proc = null;
        reject(e);
      });
      proc.on('close', (code) => {
        if (rec) rec.proc = null;
        if (rec?.canceled) return reject(new Error('CANCELED'));
        return code === 0
          ? resolve()
          : reject(new Error(analyzerErrorMessage(code, err)));
      });
    });
  }

  private async run(rec: AnalysisRecord): Promise<void> {
    let tmp: string | null = null;
    try {
      this.stage(rec, 'FETCHING', 0.1);
      const files = await this.github.fetchTerraformFiles(
        rec.installationId,
        rec.repository,
        rec.commitSha,
        rec.rootPath,
      );
      this.emit(rec, 'log', { message: `${files.length}개 Terraform 파일 수집` });
      if (rec.canceled) return;
      if (files.length === 0) {
        rec.status = 'UNSUPPORTED';
        rec.failedStage = 'FETCHING';
        this.persist(rec);
        this.emit(rec, 'error', {
          code: 'UNSUPPORTED_IAC',
          detail: '분석할 Terraform 파일이 없습니다.',
        });
        rec.events$.complete();
        return;
      }
      tmp = await mkdtemp(join(tmpdir(), 'iacsec-'));
      for (const f of files) {
        const fp = join(tmp, f.path);
        await mkdir(dirname(fp), { recursive: true });
        await writeFile(fp, f.content, 'utf-8');
      }
      this.stage(rec, 'PARSING', 0.3);
      let usagePath: string | undefined;
      if (rec.usage) {
        this.stage(rec, 'LOG_INGEST', 0.4);
        usagePath = join(tmp, '__usage.json');
        await writeFile(
          usagePath,
          JSON.stringify({
            ...(rec.usage as object),
            asOf: new Date().toISOString(),
          }),
          'utf-8',
        );
        this.emit(rec, 'log', { message: 'CloudTrail 사용 데이터 주입(LOG_INGEST)' });
      }
      this.stage(rec, 'GRAPH_BUILD', 0.5);
      this.stage(rec, 'DETECTION', 0.7);
      const reportPath = join(tmp, '__report.json');
      await this.runPython(rec, tmp, reportPath, rec.repository, usagePath);
      if (rec.canceled) return;
      const report = JSON.parse(await readFile(reportPath, 'utf-8'));
      this.stage(rec, 'EVIDENCE', 0.9);
      rec.report = report;
      rec.findings = report.findings || [];
      rec.summary = this.summarize(report);
      for (const f of rec.findings) {
        this.emit(rec, 'evidence', { findingId: f.id });
      }
      this.stage(rec, 'COMPLETED', 1);
      this.persist(rec);
      this.emit(rec, 'done', {
        analysisId: rec.id,
        summary: rec.summary,
        findingsCount: rec.findings.length,
      });
      rec.events$.complete();
    } catch (e) {
      if (rec.canceled) return; // 취소는 실패가 아님 — cancel()이 상태·이벤트 처리
      rec.failedStage = rec.status;
      rec.status = 'FAILED';
      rec.failedReason = this.classify(e);
      this.persist(rec);
      this.emit(rec, 'error', {
        code: 'ANALYSIS_FAILED',
        detail: String((e as Error)?.message || e).slice(0, 300),
        failedReason: rec.failedReason,
      });
      rec.events$.complete();
    } finally {
      if (tmp) await rm(tmp, { recursive: true, force: true }).catch(() => undefined);
    }
  }

  /** Dev-mode run: write sample vulnerable .tf files, run analyzer */
  private async runDev(rec: AnalysisRecord): Promise<void> {
    let tmp: string | null = null;
    try {
      this.stage(rec, 'FETCHING', 0.1);
      // Generate sample Terraform with over-privileged IAM
      const sampleFiles = this.generateDevTf(rec.repositoryId);
      this.emit(rec, 'log', { message: `${sampleFiles.length}개 Terraform 파일 수집 (dev)` });

      tmp = await mkdtemp(join(tmpdir(), 'iacsec-dev-'));
      for (const f of sampleFiles) {
        const fp = join(tmp, f.path);
        await mkdir(dirname(fp), { recursive: true });
        await writeFile(fp, f.content, 'utf-8');
      }

      this.stage(rec, 'PARSING', 0.3);
      let usagePath: string | undefined;
      if (rec.usage) {
        this.stage(rec, 'LOG_INGEST', 0.4);
        usagePath = join(tmp, '__usage.json');
        await writeFile(
          usagePath,
          JSON.stringify({
            ...(rec.usage as object),
            asOf: new Date().toISOString(),
          }),
          'utf-8',
        );
        this.emit(rec, 'log', { message: 'CloudTrail 사용 데이터 주입(LOG_INGEST)' });
      }
      this.stage(rec, 'GRAPH_BUILD', 0.5);
      this.stage(rec, 'DETECTION', 0.7);

      const reportPath = join(tmp, '__report.json');
      await this.runPython(rec, tmp, reportPath, rec.repository, usagePath);
      if (rec.canceled) return;
      const report = JSON.parse(await readFile(reportPath, 'utf-8'));

      this.stage(rec, 'EVIDENCE', 0.9);
      rec.report = report;
      rec.findings = report.findings || [];
      rec.summary = this.summarize(report);
      for (const f of rec.findings) {
        this.emit(rec, 'evidence', { findingId: f.id });
      }
      this.stage(rec, 'COMPLETED', 1);
      this.persist(rec);
      this.emit(rec, 'done', {
        analysisId: rec.id,
        summary: rec.summary,
        findingsCount: rec.findings.length,
      });
      rec.events$.complete();
    } catch (e) {
      if (rec.canceled) return; // 취소는 실패가 아님 — cancel()이 상태·이벤트 처리
      rec.failedStage = rec.status;
      rec.status = 'FAILED';
      rec.failedReason = 'ANALYZER_ERROR';
      this.persist(rec);
      this.emit(rec, 'error', {
        code: 'ANALYSIS_FAILED',
        detail: String((e as Error)?.message || e).slice(0, 300),
        failedReason: rec.failedReason,
      });
      rec.events$.complete();
    } finally {
      if (tmp) await rm(tmp, { recursive: true, force: true }).catch(() => undefined);
    }
  }

  /**
   * Per-repo Terraform generation. Each repo triggers EXACTLY the planned findings.
   * Repo plan:
   *   900001: ADMIN-WILDCARD(1) + TRUST-PUBLIC(1)
   *   900002: PRIVESC-PASSROLE(1) + PRIVESC-POLICY(1)
   *   900003: SERVICE-ADMIN(1) + CRED-THEFT(1)
   *   900004: S3-PUBLIC(1) + TRUST-PUBLIC(POTENTIAL,1)
   *   900005: (clean - 0 findings)
   *   900006: ADMIN-WILDCARD(1) + PRIVESC-PASSROLE(1) + TRUST-PUBLIC(1)
   */
  private generateDevTf(repoId: string): Array<{ path: string; content: string }> {
    const PROVIDER = `terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}
provider "aws" { region = "ap-northeast-2" }
`;
    const tfMap: Record<string, Array<{ path: string; content: string }>> = {
      // 시연 시나리오 대상 — 실제 flowdesk-infrastructure 레포에서 구운 픽스처.
      // provider.tf 는 판정에 쓰이지 않지만 실제 레포 구조를 그대로 보여주려고 함께 넣는다.
      repo_900000: [{ path: 'provider.tf', content: PROVIDER }, ...FLOWDESK_TF],
      // Repo 1: ADMIN-WILDCARD + TRUST-PUBLIC
      repo_900001: [
        { path: 'provider.tf', content: PROVIDER },
        { path: 'iam.tf', content: `resource "aws_iam_role" "admin" {
  name = "production-admin"
  assume_role_policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"AWS":"*"}}]}
EOF
}

resource "aws_iam_role_policy" "admin_full" {
  name = "full-access"
  role = "\${aws_iam_role.admin.id}"
  policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}
EOF
}
` },
      ],

      // Repo 2: PRIVESC-PASSROLE + PRIVESC-POLICY
      repo_900002: [
        { path: 'provider.tf', content: PROVIDER },
        { path: 'iam_roles.tf', content: `resource "aws_iam_role" "ci_deployer" {
  name = "ci-deployer"
  assume_role_policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"Service":"codebuild.amazonaws.com"}}]}
EOF
}

resource "aws_iam_role_policy" "ci_deployer_perms" {
  name = "ci-deployer-permissions"
  role = "\${aws_iam_role.ci_deployer.id}"
  policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:PassRole"],"Resource":"*"},{"Effect":"Allow","Action":["lambda:CreateFunction","lambda:UpdateFunctionCode"],"Resource":"*"},{"Effect":"Allow","Action":["iam:AttachRolePolicy"],"Resource":"*"}]}
EOF
}
` },
      ],

      // Repo 3: SERVICE-ADMIN + CRED-THEFT
      repo_900003: [
        { path: 'provider.tf', content: PROVIDER },
        { path: 'iam_data_team.tf', content: `resource "aws_iam_role" "data_engineer" {
  name = "data-engineer"
  assume_role_policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"Service":"glue.amazonaws.com"}}]}
EOF
}

resource "aws_iam_role_policy" "data_eng_access" {
  name = "data-access"
  role = "\${aws_iam_role.data_engineer.id}"
  policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*"],"Resource":"*"},{"Effect":"Allow","Action":["iam:CreateAccessKey","iam:CreateLoginProfile"],"Resource":"*"}]}
EOF
}
` },
      ],

      // Repo 4: S3-PUBLIC + TRUST-PUBLIC(POTENTIAL - has Condition)
      repo_900004: [
        { path: 'provider.tf', content: PROVIDER },
        { path: 'storage.tf', content: `resource "aws_s3_bucket" "logs" {
  bucket = "k8s-cluster-logs"
}

resource "aws_s3_bucket_policy" "logs_public" {
  bucket = "\${aws_s3_bucket.logs.id}"
  policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Sid":"PublicLogs","Effect":"Allow","Principal":"*","Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::k8s-cluster-logs","arn:aws:s3:::k8s-cluster-logs/*"]}]}
EOF
}
` },
        { path: 'iam_node.tf', content: `resource "aws_iam_role" "node_role" {
  name = "k8s-node-role"
  assume_role_policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"AWS":"*"},"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-abc123"}}}]}
EOF
}

resource "aws_iam_role_policy" "node_perms" {
  name = "node-perms"
  role = "\${aws_iam_role.node_role.id}"
  policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ec2:DescribeInstances","eks:DescribeCluster"],"Resource":"*"}]}
EOF
}
` },
      ],

      // Repo 5: CLEAN - no threats (least privilege)
      repo_900005: [
        { path: 'provider.tf', content: PROVIDER },
        { path: 'iam_lambda.tf', content: `resource "aws_iam_role" "api_lambda" {
  name = "api-gateway-lambda"
  assume_role_policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"}}]}
EOF
}

resource "aws_iam_role_policy" "lambda_logs" {
  name = "lambda-cloudwatch"
  role = "\${aws_iam_role.api_lambda.id}"
  policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],"Resource":"arn:aws:logs:ap-northeast-2:123456789012:log-group:/aws/lambda/api-*"}]}
EOF
}
` },
        { path: 'dynamodb.tf', content: `resource "aws_iam_role_policy" "lambda_dynamo" {
  name = "lambda-dynamodb"
  role = "\${aws_iam_role.api_lambda.id}"
  policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:GetItem","dynamodb:PutItem","dynamodb:Query"],"Resource":"arn:aws:dynamodb:ap-northeast-2:123456789012:table/api-sessions"}]}
EOF
}
` },
      ],

      // Repo 6: ADMIN-WILDCARD + PRIVESC-PASSROLE + TRUST-PUBLIC (complex multi-threat)
      repo_900006: [
        { path: 'provider.tf', content: PROVIDER },
        { path: 'iam_org_admin.tf', content: `resource "aws_iam_role" "org_admin" {
  name = "org-admin-cross-account"
  assume_role_policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"AWS":"*"}}]}
EOF
}

resource "aws_iam_role_policy" "org_admin_full" {
  name = "org-full-access"
  role = "\${aws_iam_role.org_admin.id}"
  policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}
EOF
}
` },
        { path: 'iam_workload.tf', content: `resource "aws_iam_role" "workload_deployer" {
  name = "workload-deployer"
  assume_role_policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"}}]}
EOF
}

resource "aws_iam_role_policy" "workload_deploy_perms" {
  name = "workload-deploy"
  role = "\${aws_iam_role.workload_deployer.id}"
  policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:PassRole"],"Resource":"*"},{"Effect":"Allow","Action":["ec2:RunInstances","lambda:CreateFunction"],"Resource":"*"}]}
EOF
}
` },
      ],
    };

    return tfMap[repoId] || tfMap['repo_900005']; // fallback to clean
  }

  private classify(e: unknown): string {
    const m = String((e as Error)?.message || e).toLowerCase();
    if (m.includes('token') || m.includes('401') || m.includes('403'))
      return 'TOKEN_EXPIRED';
    if (m.includes('size') || m.includes('too large')) return 'SIZE_LIMIT';
    return 'CLONE_FAILED';
  }

  private summarize(value: unknown): Record<string, unknown> {
    const report = (value || {}) as {
      stats?: Record<string, number>;
      findings?: Array<Record<string, unknown>>;
    };
    const s = report.stats || {};
    const findings = report.findings || [];
    const principals = new Set(findings.map((f) => f.principal));
    const privEsc = projectAttackGraph(report).paths.length;
    return {
      totalPermissions: 0,
      overPrivilegedCount: s.confirmed ?? 0,
      unusedPermissionCount: null,
      overPrivilegedRoleCount: principals.size,
      privEscPathCount: privEsc,
      confirmedCount: s.confirmed ?? 0,
      potentialCount: s.potential ?? 0,
    };
  }

  getUnusedPermissions(id: string) {
    const rec = this.require(id);
    if (rec.mode !== 'RUNTIME_ENHANCED') {
      throw new HttpException(
        {
          code: 'CAPABILITY_LOCKED',
          detail: 'CloudTrail 로그를 제공하면 미사용 권한 탐지가 활성화됩니다.',
        },
        423,
      );
    }
    const report = (rec.report || {}) as {
      unused_permissions?: Array<Record<string, unknown>>;
      usage_manifest?: Record<string, unknown> | null;
    };
    const items = (report.unused_permissions || []).map((u) => ({
      principal: u.principal,
      service: u.service,
      action: u.action ?? null,
      resource: u.resource,
      state: u.state ?? 'UNUSED',
      usageCount: u.usageCount ?? null,
      lastUsed: u.lastUsed ?? null,
      grade: u.grade,
      signalType: u.signalType ?? 'FREQUENCY',
      source: u.source ?? 'CLOUDTRAIL',
      matchConfidence: u.matchConfidence ?? 'NAME',
      removalPriority: u.removalPriority ?? 'REVIEW',
      riskFinding: u.riskFinding ?? null,
      usageMatched: u.usageMatched,
      description: u.description,
    }));
    return { items, manifest: report.usage_manifest ?? null };
  }

  /** GET .../manifest — 수집 투명성(3.9). 엔진이 계약형으로 산출한 ingestion_manifest를 렌더한다. */
  getManifest(id: string) {
    const rec = this.require(id);
    const report = (rec.report || {}) as {
      ingestion_manifest?: {
        detectedRoots?: string[];
        analyzedRoot?: string;
        filesRead?: Array<{ path: string; type: string; bytes: number }>;
        filesSkipped?: Array<{ path: string; reason: string }>;
        unresolvedRefs?: number;
        secretsFlagged?: Array<{ path: string; line: number; kind: string; value: string }>;
        unsupportedDetected?: string[];
      };
    };
    const m = report.ingestion_manifest || {};
    const roots = m.detectedRoots && m.detectedRoots.length ? m.detectedRoots : ['.'];
    return {
      detectedRoots: roots,
      analyzedRoot: m.analyzedRoot ?? rec.rootPath ?? '.',
      filesRead: m.filesRead ?? [],
      filesSkipped: m.filesSkipped ?? [],
      unresolvedRefs: m.unresolvedRefs ?? 0,
      secretsFlagged: m.secretsFlagged ?? [],
      unsupportedDetected: m.unsupportedDetected ?? [],
    };
  }

  /**
   * GET .../:id/reports/isms-p — 엔진 report를 ISMS-P 통제항목(101개) 축으로 재구성.
   * 404: 분석 없음 / 409: 분석 미완료. mapper는 파이썬 계층(analyzer.ismsp)이므로 브릿지로 호출.
   * 결정론: metadata(analyzedAt 등)는 여기(Node)서 주입한다.
   */
  async getIsmsPReport(id: string): Promise<unknown> {
    const rec = this.require(id); // 404
    if (rec.status !== 'COMPLETED' || !rec.report) {
      throw new ConflictException({
        code: 'ANALYSIS_NOT_COMPLETED',
        detail: '분석이 완료되지 않아 ISMS-P 보고서를 생성할 수 없습니다.',
      });
    }

    // ISMS 매퍼의 usage_manifest 인자는 「미사용 권한 목록」(unused_permissions, 항목마다
    // removalPriority)이다. 매칭 요약 객체(usage_manifest)를 넘기면 RUNTIME_ENHANCED 분석에서
    // 매퍼가 'str' object has no attribute 'get' 으로 죽어 ISMS-P 보고서·AI 도우미가 500 이 됐다.
    // 단, 빈 리스트([])는 매퍼가 "usage를 분석했고 위험 0건"으로 읽어 2.5.6을 SATISFIED로 판정하므로,
    // usage 미제공·미매칭은 null(입력 부족, fail-closed)로 넘긴다 — resolveUsageEvidence 참고.
    const report = rec.report as { unused_permissions?: unknown };
    const usage = resolveUsageEvidence(report);
    const payload = JSON.stringify({
      report,
      // metadata는 판정 로직과 분리(결정론). analyzedAt은 분석 생성 시각(createdAt)을
      // 사용한다 — 레코드 생성 시 한 번 정해져 이후 불변이므로 같은 분석을 다시 조회해도
      // 동일하고(결정론 유지), 판정 결과에는 영향을 주지 않는 표시용 메타데이터다.
      metadata: {
        analyzedAt: rec.createdAt,
        targetRepo: rec.repository,
        commitHash: rec.commitSha,
      },
      usage_manifest: usage.mapperInput,
      // 미제공/미매칭은 둘 다 mapperInput=null이지만 판정 사유가 다르다 — 상태를 함께 넘겨 구분한다.
      usage_state: usage.state,
      // explanationKo 후처리 수행. rag.py가 있으면 LLM, 없으면 템플릿/폴백으로
      // 채워진다(판정 필드는 불변). rag.py 유무와 무관하게 켜도 안전.
      withExplanations: true,
    });

    return this.runIsmsMapper(payload);
  }

  /**
   * 대화 컨텍스트(분석 본문)를 조립한다.
   *
   * 이 조립은 ISMS-P 매퍼를 다시 돌리는 등 비용이 크다. 대화는 한 분석에 대해
   * 수십 턴 이어지므로 **분석당 1회만** 만들고 캐시한다. 분석 레코드는 완료 후
   * 불변이라(판정 결과는 수정되지 않는다) 캐시가 낡을 수 없다.
   */
  private async buildChatAnalysis(id: string): Promise<unknown> {
    const cached = this.chatAnalysisCache.get(id);
    if (cached) return cached;

    const rec = this.require(id);
    const findingsResult = this.listFindings(id);
    const graph = this.getGraph(id);

    // STATIC 분석에서는 getUnusedPermissions()가 423을 반환하므로
    // 런타임 분석일 때만 조회한다.
    const unusedPermissions =
      rec.mode === 'RUNTIME_ENHANCED'
        ? this.getUnusedPermissions(id)
        : { items: [], manifest: null };

    // 기존 ISMS-P 매퍼 결과를 그대로 활용한다.
    const ismsp = await this.getIsmsPReport(id);

    // 각 finding의 근거 카드도 대화 컨텍스트에 포함한다.
    const evidence = rec.findings
      .map((finding) => finding.id)
      .filter((findingId): findingId is string => typeof findingId === 'string')
      .map((findingId) => this.getEvidence(id, findingId));

    const analysis = {
      threats: findingsResult.items,
      evidence,
      graph,
      unusedPermissions: unusedPermissions.items,
      ismsp,
      report: rec.report,
    };

    if (this.chatAnalysisCache.size >= CHAT_ANALYSIS_CACHE_MAX) {
      const oldest = this.chatAnalysisCache.keys().next().value;
      if (oldest) this.chatAnalysisCache.delete(oldest);
    }
    this.chatAnalysisCache.set(id, analysis);
    return analysis;
  }

  /** 완료되지 않은 분석에 대해서는 대화를 열지 않는다(409). */
  private requireChatReady(id: string): AnalysisRecord {
    const rec = this.require(id);
    if (rec.status !== 'COMPLETED' || !rec.report) {
      throw new ConflictException({
        code: 'ANALYSIS_NOT_COMPLETED',
        detail: '분석이 완료되지 않아 대화형 RAG를 사용할 수 없습니다.',
      });
    }
    return rec;
  }

  /**
   * POST .../:id/chat — 현재 분석 결과를 기반으로 대화형 RAG 응답을 생성한다.
   *
   * v1 대비 달라진 점(ADR D-28 v5 §13):
   *   - 요청마다 파이썬을 새로 띄우지 않고 **상주 워커 풀**을 쓴다.
   *   - 요청마다 타임아웃이 걸린다. v1 은 매달리면 영원히 매달렸다.
   *   - `conversationId` 를 워커 세션 키로 넘겨 **후속 질문이 해소된다.**
   *     ("그거 어떻게 고쳐?" → 직전 턴의 대상으로 다시 씀)
   */
  async getChatResponse(
    id: string,
    body: ChatRequestDto,
    userId = '',
    onEvent?: (event: WorkerEvent) => void,
  ): Promise<unknown> {
    this.requireChatReady(id);
    const analysis = await this.buildChatAnalysis(id);
    this.chatWorkers.setRoot(this.analyzerRoot());

    try {
      const answer = await this.chatWorkers.ask(
        {
          question: body.question,
          analysisId: id,
          analysis,
          sessionId: body.conversationId || '',
          userId,
          level: body.level,
          shape: body.shape,
          stream: Boolean(onEvent),
        },
        onEvent,
      );

      // **답변에 신선도를 함께 실어 보낸다.**
      //
      // 배너는 결과 화면에만 있었다. 채팅은 오래된 분석을 근거로 아무 말
      // 없이 답했고, 사용자는 지금 상태를 물었는데 옛날 답을 받았다.
      // 근거가 언제 것인지는 답의 일부다.
      const staleness = await this.computeStaleness(this.require(id));
      return { ...(answer as Record<string, unknown>), staleness };
    } catch (error) {
      const message = (error as Error).message || '';
      if (message.startsWith('CHAT_TIMEOUT')) {
        throw new HttpException(
          {
            code: 'CHAT_TIMEOUT',
            detail:
              '응답 생성이 제한 시간을 넘겨 중단했습니다. 질문을 조금 좁혀서 다시 물어봐 주세요.',
          },
          504,
        );
      }
      throw new HttpException(
        { code: 'CHAT_FAILED', detail: message.slice(0, 300) },
        502,
      );
    }
  }

  /**
   * POST .../:id/chat/stream — 같은 질의를 SSE 로 흘린다.
   *
   * 진행 이벤트(`resolved`·`tool_start`·`deterministic`·`claim`)는 화면에
   * "무엇을 조사 중인지"를 보여주기 위한 것이고, **최종 결과는 `done` 이벤트
   * 하나로 완결된다.** 중간 이벤트를 하나도 못 받아도 답은 온전하다.
   */
  chatStream(
    id: string,
    body: ChatRequestDto,
    userId = '',
  ): Observable<MessageEvent> {
    const events$ = new ReplaySubject<MessageEvent>(200);

    void this.getChatResponse(id, body, userId, (event) => {
      events$.next({ type: event.event, data: event.payload });
    })
      .then((result) => {
        events$.next({ type: 'done', data: result as object });
        events$.complete();
      })
      .catch((error: unknown) => {
        const detail =
          error instanceof HttpException
            ? (error.getResponse() as object)
            : { code: 'CHAT_FAILED', detail: String(error).slice(0, 300) };
        events$.next({ type: 'error', data: detail });
        events$.complete();
      });

    return events$.asObservable();
  }

  /** ISMS-P 매퍼(python -m analyzer.ismsp)를 stdin/stdout 브릿지로 호출. */
  private runIsmsMapper(payload: string): Promise<unknown> {
    const root = this.analyzerRoot();
    const py = this.config.get<string>('PYTHON_BIN') || 'python';
    return new Promise((resolve, reject) => {
      const proc = spawn(py, ['-m', 'analyzer.ismsp'], { cwd: root });
      let out = '';
      let err = '';
      // UTF-8로 명시 디코딩 — setEncoding은 멀티바이트(한글 3바이트)가 청크
      // 경계에서 잘려도 안전하게 이어붙인다(문자 깨짐 방지).
      proc.stdout.setEncoding('utf-8');
      proc.stderr.setEncoding('utf-8');
      proc.stdout.on('data', (d: string) => {
        out += d;
      });
      proc.stderr.on('data', (d: string) => {
        err += d;
      });
      proc.on('error', reject);
      proc.on('close', (code) => {
        if (code !== 0) {
          return reject(
            new Error(`isms mapper exited ${code}: ${err.slice(0, 500)}`),
          );
        }
        try {
          resolve(JSON.parse(out));
        } catch (e) {
          reject(new Error(`isms mapper bad json: ${(e as Error).message}`));
        }
      });
      proc.stdin.write(payload, 'utf-8');
      proc.stdin.end();
    });
  }

  // runChatRag(요청마다 spawn)은 제거했다. 상주 워커 풀이 대신한다
  // (`ChatWorkerService`, ADR D-28 v5 §13). 이유:
  //   1) 코퍼스·E2 색인을 매 요청 다시 만드는 비용
  //   2) 타임아웃 부재 — 매달린 프로세스가 회수되지 않았다
  //   3) 동시성 상한 부재

  /** DELETE .../:id — 진행 중 분석 취소(3.3). spawn 중단·상태 CANCELED. 멱등. */
  cancel(id: string) {
    const rec = this.require(id);
    const terminal: Status[] = ['COMPLETED', 'FAILED', 'UNSUPPORTED', 'CANCELED'];
    if (terminal.includes(rec.status)) {
      return { id, status: rec.status, alreadyFinished: true };
    }
    rec.canceled = true;
    if (rec.proc) {
      try {
        rec.proc.kill('SIGTERM');
      } catch {
        /* 이미 종료됨 */
      }
      rec.proc = null;
    }
    rec.status = 'CANCELED';
    rec.failedStage = null;
    rec.failedReason = null;
    this.persist(rec);
    this.emit(rec, 'error', {
      code: 'CANCELED',
      detail: '사용자가 분석을 취소했습니다.',
    });
    rec.events$.complete();
    return { id, status: 'CANCELED' as Status, alreadyFinished: false };
  }

  /** PATCH .../findings/:fid/triage — 개인 트리아지 상태(3.4). 판정·코드 불변. */
  updateTriage(id: string, fid: string, triage: string) {
    const rec = this.require(id);
    const exists = rec.findings.some((f) => f.id === fid);
    if (!exists) {
      throw new NotFoundException({
        code: 'FINDING_NOT_FOUND',
        detail: 'finding을 찾을 수 없습니다.',
      });
    }
    rec.triage[fid] = triage;
    const updatedAt = new Date().toISOString();
    this.persistStore.updateTriage(id, rec.triage, updatedAt);
    return { findingId: fid, triage, updatedAt };
  }

  async getDetail(id: string) {
    const rec = this.require(id);
    return {
      id: rec.id,
      repository: rec.repository,
      branch: rec.branch,
      commitSha: rec.commitSha,
      mode: rec.mode,
      status: rec.status,
      progress: rec.progress,
      summary: rec.report ? this.summarize(rec.report) : rec.summary,
      capabilities: rec.capabilities,
      capabilityNotice:
        rec.mode === 'STATIC'
          ? 'CloudTrail 미제공 — 미사용 권한 분석은 비활성(STATIC)'
          : null,
      failedStage: rec.failedStage,
      failedReason: rec.failedReason,
      staleness: await this.computeStaleness(rec),
    };
  }

  /**
   * 신선도(7.1.1) — 분석 시점 커밋과 레포 현재 HEAD를 비교해 isStale 산출.
   * · 완료된 분석에만 적용(진행 중/실패는 비교 무의미).
   * · GitHub 조회는 60초 캐싱(폴링 폭주 방지) + 실패 시 안전 폴백(스텁 유지).
   * · commitsBehind(정확한 커밋 수)는 GitHub compare API가 필요 — 확장 지점(github.service).
   */
  private async computeStaleness(rec: AnalysisRecord) {
    const blocked = stalenessBlocker(rec);
    if (blocked) return unknownStaleness(rec.commitSha, blocked);

    const now = Date.now();
    if (rec.staleCheck && now - rec.staleCheck.at < 60_000) {
      const { at: _at, ...cached } = rec.staleCheck;
      return cached;
    }

    try {
      const current = await this.github.resolveCommit(
        rec.installationId,
        rec.repository,
        rec.branch,
      );
      if (!current) return unknownStaleness(rec.commitSha, 'LOOKUP_FAILED');
      const verdict = checkedStaleness(rec.commitSha, current);
      rec.staleCheck = { at: now, ...verdict };
      return verdict;
    } catch {
      // TOKEN_EXPIRED·네트워크 등. **조용히 최신인 척하지 않는다** —
      // 확인하지 못했다는 사실 자체가 사용자가 알아야 할 정보다.
      return unknownStaleness(rec.commitSha, 'LOOKUP_FAILED');
    }
  }

  stream(id: string): Observable<MessageEvent> {
    const rec = this.require(id);
    // Reopened/completed analyses must not replay an old cached summary.
    if (rec.status === 'COMPLETED' && rec.report) {
      return of({ type: 'done', data: { analysisId: rec.id,
        summary: this.summarize(rec.report), findingsCount: rec.findings.length } });
    }
    return rec.events$.asObservable();
  }

  listFindings(id: string, tier?: string) {
    const rec = this.require(id);
    let items = rec.findings;
    if (tier) items = items.filter((f) => f.tier === tier);
    return {
      items: items.map((f) => {
        const fr = f as Record<string, unknown>;
        return {
          findingId: f.id,
          file: (fr.source_file as string) || f.principal,
          lineNo: (fr.source_line as number) || null,
          principal: f.principal,
          riskType: f.rule,
          riskLevel: f.severity,
          tier: f.tier,
          summary: f.title,
          techniqueId: f.rule,
          hasRemediation: !!(
            f.evidence && (f.evidence as Record<string, unknown>).remediation_ko
          ),
          triage: rec.triage[String(f.id)] ?? 'none',
        };
      }),
      nextCursor: null,
    };
  }

  getEvidence(id: string, fid: string) {
    const rec = this.require(id);
    const f = rec.findings.find((x) => x.id === fid) as
      | Record<string, unknown>
      | undefined;
    if (!f) {
      throw new NotFoundException({
        code: 'FINDING_NOT_FOUND',
        detail: 'finding을 찾을 수 없습니다.',
      });
    }
    const ev = (f.evidence || {}) as Record<string, string>;
    const report = rec.report as { stats?: Record<string, string> } | null;
    return {
      // 근거면(evidence)
      findingId: f.id,
      techniqueId: f.rule,
      tier: f.tier,
      kbVersion: report?.stats?.catalog_version || 'kb',
      sourcesStatus: 'READY',
      sources: ev.standard
        ? [{ type: 'STANDARD', ref: ev.standard, excerpt: ev.technique || '', relevance: 1 }]
        : [],
      explanationStatus: ev.explain_ko ? 'READY' : 'UNAVAILABLE',
      explanationKo: ev.explain_ko || null,
      citations: f.source_file
        ? [
            {
              sentenceIdx: 0,
              filePath: f.source_file as string,
              lineNo: (f.source_line as number) || null,
              statementArn: null,
            },
          ]
        : [],
      // 소스 위치·코드뷰(3.4) — 선언부 스니펫(시크릿 마스킹됨)
      sourceFile: (f.source_file as string) || null,
      sourceLine: (f.source_line as number) || null,
      sourceSnippet: (f.source_snippet as unknown[]) || [],
      remediation: {
        mitigation: ev.remediation_ko || null,
        suggestedFix: ev.suggested_fix || null,
      },
      // 독립 검증(D-24): status VERIFIED|DISAGREEMENT|UNVERIFIED, method SMT|CROSS_CHECK
      verification: f.verification || null,
      // 판정면(즉시): decisionTrace + provenance
      decisionTrace: f.decision_trace || [],
      reasonPotential: f.reason_potential || '',
      // The UI badge describes a control point on displayed paths, not the
      // engine's broader legacy mitigation hint (e.g. existing administrators).
      chokepoint: projectAttackGraph(rec.report).paths.some(p => p.findingIds.includes(fid)),
      title: f.title,
      severity: f.severity,
      principal: f.principal,
      actions: f.actions || [],
      resources: f.resources || [],
    };
  }

  getGraph(id: string) {
    const rec = this.require(id);
    const report = (rec.report || {}) as {
      graph?: { nodes: Array<Record<string, unknown>>; edges: Array<Record<string, unknown>> };
      findings?: Array<Record<string, unknown>>;
      stats?: Record<string, string>;
    };
    const { nodes, edges, paths } = projectAttackGraph(report);
    const provenance = {
      actionCatalogVer: report.stats?.catalog_version || '',
      simulatorRuleVer: '1.0',
      pathDefinitionVer: PATH_DEFINITION_VERSION,
      kbVer: 'kb',
      analyzedCommit: rec.commitSha,
    };
    const integrityHash =
      'sha256:' +
      createHash('sha256').update(JSON.stringify({ nodes, edges, paths })).digest('hex');
    return { nodes, edges, paths, provenance, integrityHash };
  }

  /**
   * GET .../chokepoints — 최고 레버리지 차단 지점(D-20). 끊기는 CONFIRMED 경로 수 내림차순.
   * 초크포인트(주체)마다 대표 능력 엣지(ESCALATES_TO/CAN_ASSUME)를 붙여 계약 Chokepoint 형태로 산출.
   */
  listChokepoints(id: string) {
    return { items: projectChokepoints(this.getGraph(id)) };
  }

  /** DEV ONLY: Inject a report file as a completed analysis for local UI testing. */
  async devInject(reportPath: string, userId: string): Promise<string> {
    const raw = await readFile(reportPath, 'utf-8');
    const report = JSON.parse(raw);
    const id = 'ana_dev_' + randomBytes(4).toString('hex');
    const rec: AnalysisRecord = {
      id,
      userId,
      installationId: 0,
      repository: report.name || 'dev-repo',
      repositoryId: 'repo_dev',
      branch: 'main',
      commitSha: report.commit || 'DEV',
      mode: 'STATIC',
      rootPath: null,
      createdAt: new Date().toISOString(),
      status: 'COMPLETED',
      progress: 1,
      summary: this.summarize(report),
      capabilities: this.caps('STATIC'),
      failedStage: null,
      failedReason: null,
      report,
      findings: report.findings || [],
      events$: new ReplaySubject<MessageEvent>(200),
      seq: 0,
      cloudtrailUploadId: null,
      usage: null,
      canceled: false,
      proc: null,
      triage: {},
    };
    rec.events$.complete();
    this.store.set(id, rec);
    return id;
  }

  /** 회원탈퇴(3-3): 사용자의 모든 분석을 메모리·DB에서 파기. */
  purgeUser(userId: string): number {
    let n = 0;
    for (const [id, rec] of this.store) {
      if (rec.userId === userId) {
        rec.canceled = true;
        try {
          rec.proc?.kill('SIGTERM');
        } catch {
          /* noop */
        }
        rec.events$.complete();
        this.chatAnalysisCache.delete(id);
        this.store.delete(id);
        n += 1;
      }
    }
    this.persistStore.deleteByUser(userId);
    return n;
  }

  assertAccess(id: string, userId: string): void {
    const rec = this.require(id);
    // Return the same response for unknown and foreign IDs. ADMIN does not
    // confer access to another user's private repository contents.
    if (rec.userId !== userId) {
      throw new NotFoundException({
        code: 'ANALYSIS_NOT_FOUND',
        detail: '분석을 찾을 수 없습니다.',
      });
    }
  }

  private require(id: string): AnalysisRecord {
    const rec = this.store.get(id);
    if (!rec) {
      throw new NotFoundException({
        code: 'ANALYSIS_NOT_FOUND',
        detail: '분석을 찾을 수 없습니다.',
      });
    }
    return rec;
  }
}
