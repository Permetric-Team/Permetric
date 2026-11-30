/**
 * SQLite 드라이버 — **저장소마다 따로 정하지 않는다.**
 *
 * 무엇이 잘못됐었나:
 *   드라이버를 고르는 코드가 두 저장소(분석 이력·세션)에 **복사돼** 있었다.
 *   분석 이력 쪽만 내장 드라이버로 고쳤더니, 세션 쪽은 그대로 실패했다.
 *
 *     [AnalysisStore] SQLite 영속화 활성화
 *     [SessionStore]  SQLite 초기화 실패 — 인메모리 전용
 *
 *   같은 결정이 두 군데 있으면 반드시 한쪽만 고치게 된다. 그래서 결정을
 *   한 모듈로 모으고, 두 저장소가 실제로 그것을 쓰는지 여기서 확인한다.
 */
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

import { openSqlite, type OpenedDb } from './sqlite-driver';
import { AnalysisStore } from '../analyses/analysis.store';
import { MemorySessionStore } from '../auth/memory-session.store';

describe('openSqlite', () => {
  const databases: OpenedDb[] = [];
  const openTestDb = (file: string) => {
    const opened = openSqlite(file);
    if (opened) databases.push(opened);
    return opened;
  };
  let dir = '';

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'drv-'));
  });
  afterEach(() => {
    for (const opened of databases.splice(0)) opened.db.close();
    rmSync(dir, { recursive: true, force: true });
  });

  it('설치가 필요 없는 내장 드라이버를 먼저 쓴다', () => {
    const opened = openTestDb(join(dir, 'a.db'));
    expect(opened).not.toBeNull();
    expect(opened!.driver).toBe('node:sqlite');
  });

  it('연 DB 로 실제 읽고 쓸 수 있다', () => {
    const { db } = openTestDb(join(dir, 'b.db'))!;
    db.exec('CREATE TABLE t (id TEXT PRIMARY KEY, n INTEGER)');
    db.prepare('INSERT INTO t (id, n) VALUES (@id, @n)').run({ id: 'x', n: 1 });
    expect(db.prepare('SELECT * FROM t').all()).toEqual([{ id: 'x', n: 1 }]);
  });

  it('이름 있는 파라미터(@name)가 동작한다', () => {
    // 두 드라이버의 바인딩 방식이 갈리는 지점이다. 저장 코드가 전부
    // `@name` 을 쓰므로 여기서 고정한다.
    const { db } = openTestDb(join(dir, 'c.db'))!;
    db.exec('CREATE TABLE t (a TEXT, b TEXT)');
    db.prepare('INSERT INTO t (a, b) VALUES (@a, @b)').run({ a: '1', b: null });
    expect(db.prepare('SELECT * FROM t').all()).toEqual([{ a: '1', b: null }]);
  });
});

describe('두 저장소가 같은 드라이버를 쓴다', () => {
  let dir = '';
  let prev: string | undefined;
  const stores: Array<AnalysisStore | MemorySessionStore> = [];
  const track = <T extends AnalysisStore | MemorySessionStore>(store: T): T => {
    stores.push(store);
    return store;
  };

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'drv2-'));
    prev = process.env.DATA_DIR;
    process.env.DATA_DIR = dir;
  });
  afterEach(() => {
    for (const store of stores.splice(0)) store.onModuleDestroy();
    if (prev === undefined) delete process.env.DATA_DIR;
    else process.env.DATA_DIR = prev;
    rmSync(dir, { recursive: true, force: true });
  });

  it('**한쪽만 켜지는 일이 없다**', () => {
    const analyses = track(new AnalysisStore());
    const sessions = track(new MemorySessionStore());

    expect(analyses.driver).toBe(sessions.driver);
    expect(analyses.driver).not.toBe('none');
  });

  it('세션도 재시작 후 살아남는다', async () => {
    const store = track(new MemorySessionStore());
    await store.set('sid-1', { userId: 'usr_me' } as never, 600);

    store.onModuleDestroy();

    // 새 인스턴스 = 프로세스를 껐다 켠 것.
    const restarted = track(new MemorySessionStore());
    expect(await restarted.get('sid-1')).toEqual({ userId: 'usr_me' });
  });

  it('만료된 세션은 복원하지 않는다', async () => {
    const store = track(new MemorySessionStore());
    await store.set('sid-old', { userId: 'usr_me' } as never, -1);

    expect(await track(new MemorySessionStore()).get('sid-old')).toBeNull();
  });

  it('회원 탈퇴는 모든 로그인 세션을 지우고 다른 사용자는 보존한다', async () => {
    const store = track(new MemorySessionStore());
    await store.set('alice-1', { userId: 'alice' } as never, 600);
    await store.set('alice-2', { userId: 'alice' } as never, 600);
    await store.set('bob-1', { userId: 'bob' } as never, 600);
    await store.deleteByUser('alice');
    expect(await store.get('alice-1')).toBeNull();
    expect(await store.get('alice-2')).toBeNull();
    store.onModuleDestroy();
    const restarted = track(new MemorySessionStore());
    expect(await restarted.get('alice-1')).toBeNull();
    expect(await restarted.get('alice-2')).toBeNull();
    expect(await restarted.get('bob-1')).toEqual({ userId: 'bob' });
  });
});
