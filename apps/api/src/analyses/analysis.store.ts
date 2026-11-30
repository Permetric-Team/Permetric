import { Injectable, OnModuleDestroy } from '@nestjs/common';
import { join } from 'path';
import { mkdirSync } from 'fs';

/**
 * 분석 이력 영속화(Phase 1-1) — SQLite.
 *
 * 판정(결정론 엔진)에는 개입하지 않는다 — 이 계층은 결과의 저장/복원만 담당한다.
 *
 * 드라이버 선택은 `shared/sqlite-driver` 가 **한 군데서** 정한다. 예전에는
 * 이 파일과 세션 저장소가 각자 복사본을 갖고 있어서, 한쪽만 고치면 다른
 * 쪽은 그대로 실패했다.
 */
import {
  openSqlite,
  type SqliteDb,
  type SqliteDriver,
} from '../shared/sqlite-driver';

export interface PersistedAnalysis {
  id: string;
  userId: string;
  installationId: number;
  repository: string;
  repositoryId: string;
  branch: string;
  commitSha: string;
  mode: string;
  rootPath: string | null;
  status: string;
  progress: number;
  summary: Record<string, unknown>;
  capabilities: Record<string, boolean>;
  failedStage: string | null;
  failedReason: string | null;
  report: unknown | null;
  findings: Array<Record<string, unknown>>;
  cloudtrailUploadId: string | null;
  usage: object | null;
  triage: Record<string, string>;
  createdAt: string;
  updatedAt: string;
}

@Injectable()
export class AnalysisStore implements OnModuleDestroy {
  private db: SqliteDb | null = null;

  /**
   * 열려 있는 연결. `enabled` 가 참일 때만 부른다.
   *
   * 예전에는 `db: any` 라 이 검사가 통째로 없었다. 타입을 제대로 붙이니
   * "꺼져 있는데 쓰려 한다" 를 컴파일러가 잡아준다.
   */
  private get conn(): SqliteDb {
    if (!this.db) throw new Error('AnalysisStore: SQLite 연결이 없습니다');
    return this.db;
  }
  readonly enabled: boolean;

  /** 어떤 드라이버로 열렸는지. 부팅 로그와 진단에 쓴다. */
  readonly driver: SqliteDriver;

  constructor() {
    const dir = process.env.DATA_DIR || join(process.cwd(), 'data');
    let opened: { db: SqliteDb; driver: SqliteDriver } | null = null;
    try {
      mkdirSync(dir, { recursive: true });
      opened = openSqlite(join(dir, 'analyses.db'));
    } catch {
      opened = null;
    }

    if (!opened) {
      this.enabled = false;
      this.driver = 'none';
      // eslint-disable-next-line no-console
      console.warn(
        '[AnalysisStore] 사용할 수 있는 SQLite 드라이버가 없습니다 — 인메모리 전용' +
          '(재시작 시 이력 소멸). Node 22.5 이상이면 내장 드라이버가 자동으로 쓰입니다.',
      );
      return;
    }

    this.driver = opened.driver;
    try {
      this.db = opened.db;
      // `pragma()` 는 better-sqlite3 전용 API 다. 두 드라이버 모두 지원하는
      // `exec()` 로 통일한다.
      this.conn.exec('PRAGMA journal_mode = WAL');
      this.conn.exec(`
        CREATE TABLE IF NOT EXISTS analyses (
          id TEXT PRIMARY KEY,
          user_id TEXT,
          installation_id INTEGER,
          repository TEXT,
          repository_id TEXT,
          branch TEXT,
          commit_sha TEXT,
          mode TEXT,
          root_path TEXT,
          status TEXT,
          progress REAL,
          summary_json TEXT,
          capabilities_json TEXT,
          failed_stage TEXT,
          failed_reason TEXT,
          report_json TEXT,
          findings_json TEXT,
          cloudtrail_upload_id TEXT,
          usage_json TEXT,
          triage_json TEXT,
          created_at TEXT,
          updated_at TEXT
        )
      `);
      this.enabled = true;
      // eslint-disable-next-line no-console
      console.log('[AnalysisStore] SQLite 영속화 활성화:', join(dir, 'analyses.db'));
    } catch (e) {
      this.onModuleDestroy();
      this.enabled = false;
      // eslint-disable-next-line no-console
      console.warn(
        '[AnalysisStore] SQLite 초기화 실패 — 인메모리 전용:',
        (e as Error).message,
      );
    }
  }

  onModuleDestroy(): void {
    this.db?.close();
    this.db = null;
  }

  upsert(a: PersistedAnalysis): void {
    if (!this.enabled) return;
    try {
      this.conn
        .prepare(
          `INSERT INTO analyses (
            id, user_id, installation_id, repository, repository_id, branch, commit_sha,
            mode, root_path, status, progress, summary_json, capabilities_json,
            failed_stage, failed_reason, report_json, findings_json,
            cloudtrail_upload_id, usage_json, triage_json, created_at, updated_at
          ) VALUES (
            @id, @user_id, @installation_id, @repository, @repository_id, @branch, @commit_sha,
            @mode, @root_path, @status, @progress, @summary_json, @capabilities_json,
            @failed_stage, @failed_reason, @report_json, @findings_json,
            @cloudtrail_upload_id, @usage_json, @triage_json, @created_at, @updated_at
          )
          ON CONFLICT(id) DO UPDATE SET
            status=excluded.status, progress=excluded.progress,
            summary_json=excluded.summary_json, capabilities_json=excluded.capabilities_json,
            failed_stage=excluded.failed_stage, failed_reason=excluded.failed_reason,
            report_json=excluded.report_json, findings_json=excluded.findings_json,
            cloudtrail_upload_id=excluded.cloudtrail_upload_id, usage_json=excluded.usage_json,
            triage_json=excluded.triage_json, updated_at=excluded.updated_at`,
        )
        .run({
          id: a.id,
          user_id: a.userId,
          installation_id: a.installationId,
          repository: a.repository,
          repository_id: a.repositoryId,
          branch: a.branch,
          commit_sha: a.commitSha,
          mode: a.mode,
          root_path: a.rootPath,
          status: a.status,
          progress: a.progress,
          summary_json: JSON.stringify(a.summary ?? {}),
          capabilities_json: JSON.stringify(a.capabilities ?? {}),
          failed_stage: a.failedStage,
          failed_reason: a.failedReason,
          report_json: a.report == null ? null : JSON.stringify(a.report),
          findings_json: JSON.stringify(a.findings ?? []),
          cloudtrail_upload_id: a.cloudtrailUploadId,
          usage_json: a.usage == null ? null : JSON.stringify(a.usage),
          triage_json: JSON.stringify(a.triage ?? {}),
          created_at: a.createdAt,
          updated_at: a.updatedAt,
        });
    } catch (e) {
      // eslint-disable-next-line no-console
      console.warn('[AnalysisStore] upsert 실패:', (e as Error).message);
    }
  }

  updateTriage(id: string, triage: Record<string, string>, updatedAt: string): void {
    if (!this.enabled) return;
    try {
      this.conn
        .prepare('UPDATE analyses SET triage_json=?, updated_at=? WHERE id=?')
        .run(JSON.stringify(triage), updatedAt, id);
    } catch (e) {
      // eslint-disable-next-line no-console
      console.warn('[AnalysisStore] updateTriage 실패:', (e as Error).message);
    }
  }

  /** 회원탈퇴(3-3): 해당 사용자의 모든 분석 이력 삭제. */
  deleteByUser(userId: string): void {
    if (!this.enabled) return;
    try {
      this.conn.prepare('DELETE FROM analyses WHERE user_id=?').run(userId);
    } catch (e) {
      // eslint-disable-next-line no-console
      console.warn('[AnalysisStore] deleteByUser 실패:', (e as Error).message);
    }
  }

  all(): PersistedAnalysis[] {
    if (!this.enabled) return [];
    try {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const rows: any[] = this.conn.prepare('SELECT * FROM analyses').all();
      return rows.map((r) => ({
        id: r.id,
        userId: r.user_id,
        installationId: r.installation_id,
        repository: r.repository,
        repositoryId: r.repository_id,
        branch: r.branch,
        commitSha: r.commit_sha,
        mode: r.mode,
        rootPath: r.root_path,
        status: r.status,
        progress: r.progress,
        summary: r.summary_json ? JSON.parse(r.summary_json) : {},
        capabilities: r.capabilities_json ? JSON.parse(r.capabilities_json) : {},
        failedStage: r.failed_stage,
        failedReason: r.failed_reason,
        report: r.report_json ? JSON.parse(r.report_json) : null,
        findings: r.findings_json ? JSON.parse(r.findings_json) : [],
        cloudtrailUploadId: r.cloudtrail_upload_id,
        usage: r.usage_json ? JSON.parse(r.usage_json) : null,
        triage: r.triage_json ? JSON.parse(r.triage_json) : {},
        createdAt: r.created_at,
        updatedAt: r.updated_at,
      }));
    } catch (e) {
      // eslint-disable-next-line no-console
      console.warn('[AnalysisStore] all 실패:', (e as Error).message);
      return [];
    }
  }
}
