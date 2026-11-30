/**
 * 분석 이력 영속화 — **재시작해도 남는가.**
 *
 * 무엇이 잘못됐었나:
 *   `better-sqlite3` 는 Node 버전에 맞는 네이티브 바이너리가 필요하다.
 *   Node 24 + Visual Studio 미설치 환경에서는 미리 만들어진 바이너리도 없고
 *   컴파일도 못 해서 설치가 실패했다.
 *
 *   그런데 저장소는 그 실패를 **조용히 삼켰다.** 저장은 no-op 이 되고,
 *   재시작마다 이력이 사라졌다. 화면은 그것을 "분석한 적 없음" 으로 보여줬다 —
 *   확인하지 못한 것을 "없다" 고 말하는, 이 프로젝트가 가장 피하려는 실패다.
 *
 *   시험이 없어서 아무도 몰랐다. 저장 계층을 실제로 열어보는 시험이 있었다면
 *   `enabled === false` 에서 바로 걸렸을 것이다.
 *
 * 지금은 Node 내장 `node:sqlite` 를 먼저 쓴다. 설치할 것이 없으므로
 * 이 실패 자체가 일어날 수 없다.
 */
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

import { AnalysisStore, type PersistedAnalysis } from './analysis.store';

function record(over: Partial<PersistedAnalysis> = {}): PersistedAnalysis {
  return {
    id: 'ana_1',
    userId: 'usr_me',
    installationId: 77,
    repository: 'wooyuel/iac-vuln-demo',
    repositoryId: 'repo_555',
    branch: 'main',
    commitSha: 'abc1234',
    mode: 'STATIC',
    rootPath: null,
    status: 'COMPLETED',
    progress: 1,
    summary: { confirmedCount: 4, potentialCount: 1 },
    capabilities: { staticOverPrivilegeEstimate: true },
    failedStage: null,
    failedReason: null,
    report: { findings: [{ id: 'F-1' }] },
    findings: [{ id: 'F-1' }],
    cloudtrailUploadId: null,
    usage: null,
    triage: {},
    createdAt: '2026-08-20T01:00:00Z',
    updatedAt: '2026-08-20T01:00:00Z',
    ...over,
  };
}

describe('AnalysisStore', () => {
  let dir = '';
  let prev: string | undefined;
  const stores: AnalysisStore[] = [];
  const makeStore = () => {
    const store = new AnalysisStore();
    stores.push(store);
    return store;
  };

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'store-'));
    prev = process.env.DATA_DIR;
    process.env.DATA_DIR = dir;
  });

  afterEach(() => {
    for (const store of stores.splice(0)) store.onModuleDestroy();
    if (prev === undefined) delete process.env.DATA_DIR;
    else process.env.DATA_DIR = prev;
    rmSync(dir, { recursive: true, force: true });
  });

  it('**저장소가 실제로 열린다** — 조용히 꺼져 있으면 안 된다', () => {
    const store = makeStore();
    expect(store.enabled).toBe(true);
    expect(store.driver).not.toBe('none');
  });

  it('설치가 필요 없는 내장 드라이버를 먼저 쓴다', () => {
    // Node 22.5+ 에서는 `node:sqlite` 가 항상 있다. 네이티브 빌드 실패에
    // 영속성이 좌우되지 않는 것이 이 선택의 요점이다.
    expect(makeStore().driver).toBe('node:sqlite');
  });

  it('넣은 것을 그대로 돌려준다', () => {
    const store = makeStore();
    store.upsert(record());

    const [got] = store.all();
    expect(got.id).toBe('ana_1');
    expect(got.repository).toBe('wooyuel/iac-vuln-demo');
    expect(got.summary).toEqual({ confirmedCount: 4, potentialCount: 1 });
    expect(got.findings).toEqual([{ id: 'F-1' }]);
  });

  it('**재시작해도 남는다**', () => {
    const original = makeStore();
    original.upsert(record());
    original.onModuleDestroy();

    // 새 인스턴스 = 프로세스를 껐다 켠 것과 같다.
    const restarted = makeStore();
    expect(restarted.all().map((a) => a.id)).toEqual(['ana_1']);
  });

  it('같은 ID 는 덮어쓴다 (분석 진행 → 완료)', () => {
    const store = makeStore();
    store.upsert(record({ status: 'DETECTION', progress: 0.7, summary: {} }));
    store.upsert(record({ status: 'COMPLETED', progress: 1 }));

    const rows = store.all();
    expect(rows).toHaveLength(1);
    expect(rows[0].status).toBe('COMPLETED');
  });

  it('분류(triage) 변경이 저장된다', () => {
    const store = makeStore();
    store.upsert(record());
    store.updateTriage('ana_1', { 'F-1': 'reviewed' }, '2026-08-20T02:00:00Z');

    expect(makeStore().all()[0].triage).toEqual({ 'F-1': 'reviewed' });
  });

  it('회원 탈퇴 시 그 사람의 이력만 지운다', () => {
    const store = makeStore();
    store.upsert(record({ id: 'ana_1', userId: 'usr_me' }));
    store.upsert(record({ id: 'ana_2', userId: 'usr_other' }));

    store.deleteByUser('usr_me');
    expect(store.all().map((a) => a.userId)).toEqual(['usr_other']);
  });

  it('null 필드를 그대로 보존한다', () => {
    const store = makeStore();
    store.upsert(record({ report: null, usage: null, rootPath: null }));

    const [got] = store.all();
    expect(got.report).toBeNull();
    expect(got.usage).toBeNull();
    expect(got.rootPath).toBeNull();
  });
});
