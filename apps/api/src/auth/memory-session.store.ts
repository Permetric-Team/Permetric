import { Injectable, OnModuleDestroy } from '@nestjs/common';
import { join } from 'path';
import { mkdirSync } from 'fs';
import { SessionStore, SessionData } from './session.store';

/**
 * 세션 스토어 — 인메모리 + SQLite 영속화(Phase 1-2 / 3-1).
 *
 * 세션을 파일 DB(data/sessions.db)에 write-through 하고 부팅 시 복원한다.
 * 그 결과 api 재시작·브라우저 하드리로드 후에도 로그인이 유지된다.
 *
 * 드라이버 선택은 `shared/sqlite-driver` 가 **한 군데서** 정한다. 예전에는
 * 이 파일이 `better-sqlite3` 를 직접 require 해서, 분석 저장소만 고쳤을 때
 * 여기는 그대로 실패했다 — `[SessionStore] SQLite 초기화 실패`.
 */
import {
  openSqlite,
  type SqliteDb,
  type SqliteDriver,
} from '../shared/sqlite-driver';

@Injectable()
export class MemorySessionStore implements SessionStore, OnModuleDestroy {
  private store = new Map<string, { data: SessionData; expiresAt: number }>();
  private db: SqliteDb | null = null;

  /** 어떤 드라이버로 열렸는지. 로그와 진단에 쓴다. */
  readonly driver: SqliteDriver;

  constructor() {
    const dir = process.env.DATA_DIR || join(process.cwd(), 'data');
    let opened: { db: SqliteDb; driver: SqliteDriver } | null = null;
    try {
      mkdirSync(dir, { recursive: true });
      opened = openSqlite(join(dir, 'sessions.db'));
    } catch {
      opened = null;
    }

    if (!opened) {
      this.driver = 'none';
      // eslint-disable-next-line no-console
      console.warn(
        '[SessionStore] 사용할 수 있는 SQLite 드라이버가 없습니다 — 인메모리 전용' +
          '(재시작 시 로그아웃). Node 22.5 이상이면 내장 드라이버가 자동으로 쓰입니다.',
      );
      return;
    }

    this.driver = opened.driver;
    try {
      this.db = opened.db;
      this.db.exec('PRAGMA journal_mode = WAL');
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS sessions (
          session_id TEXT PRIMARY KEY,
          data_json TEXT,
          expires_at INTEGER
        )
      `);
      this.hydrate();
      // eslint-disable-next-line no-console
      console.log(
        `[SessionStore] SQLite 세션 영속화 활성화 (${opened.driver})`,
      );
    } catch (e) {
      this.onModuleDestroy();
      // eslint-disable-next-line no-console
      console.warn(
        '[SessionStore] SQLite 초기화 실패 — 인메모리 전용:',
        (e as Error).message,
      );
    }
  }

  onModuleDestroy(): void {
    this.db?.close();
    this.db = null;
  }

  private hydrate(): void {
    if (!this.db) return;
    const now = Date.now();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const rows: any[] = this.db.prepare('SELECT * FROM sessions').all();
    for (const r of rows) {
      if (r.expires_at > now) {
        this.store.set(r.session_id, {
          data: JSON.parse(r.data_json),
          expiresAt: r.expires_at,
        });
      }
    }
  }

  async get(sessionId: string): Promise<SessionData | null> {
    const entry = this.store.get(sessionId);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      await this.delete(sessionId);
      return null;
    }
    return entry.data;
  }

  async set(
    sessionId: string,
    data: SessionData,
    ttlSeconds: number,
  ): Promise<void> {
    const expiresAt = Date.now() + ttlSeconds * 1000;
    this.store.set(sessionId, { data, expiresAt });
    if (this.db) {
      try {
        this.db
          .prepare(
            `INSERT INTO sessions (session_id, data_json, expires_at)
             VALUES (?, ?, ?)
             ON CONFLICT(session_id) DO UPDATE SET
               data_json=excluded.data_json, expires_at=excluded.expires_at`,
          )
          .run(sessionId, JSON.stringify(data), expiresAt);
      } catch {
        /* 영속화 실패는 무시(인메모리는 이미 반영) */
      }
    }
  }

  async deleteByUser(userId: string): Promise<void> {
    // Invalidate every login, including sessions restored from SQLite.
    for (const [sid, entry] of this.store) {
      if (entry.data.userId === userId) await this.delete(sid);
    }
    if (this.db) {
      this.db.prepare("DELETE FROM sessions WHERE json_extract(data_json, '$.userId') = ?")
        .run(userId);
    }
  }

  async delete(sessionId: string): Promise<void> {
    this.store.delete(sessionId);
    if (this.db) {
      try {
        this.db.prepare('DELETE FROM sessions WHERE session_id=?').run(sessionId);
      } catch {
        /* noop */
      }
    }
  }
}
