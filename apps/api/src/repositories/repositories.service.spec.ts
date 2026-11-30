/**
 * 레포 목록이 **어디서** 분석 이력을 읽는가.
 *
 * 무엇이 잘못됐었나 (두 번 틀렸다):
 *   ① 처음에는 개발용 하드코딩표만 봤다 → 실제 레포는 늘 "미분석".
 *   ② 고친다고 `AnalysisStore`(SQLite)를 읽게 했다. 그런데
 *      `better-sqlite3` 가 빌드되지 않은 환경에서는 그 저장소가 통째로
 *      비어 있다(`all()` 이 `[]`). 분석을 막 끝내고 돌아와도 여전히
 *      "미분석" 이었다 — 증상이 똑같아서 같은 버그처럼 보였다.
 *
 *   원천은 `AnalysesService` 의 **인메모리 store** 다. 부팅 때 SQLite 에서
 *   복원되고 이후 모든 분석이 여기 들어오므로 어떤 환경에서도 최신이다.
 *
 * 이 시험이 고정하는 것:
 *   목록은 **분석을 관리하는 쪽**에 묻는다. 저장소를 직접 훔쳐보지 않는다.
 *   저장소를 다시 읽게 바꾸면 아래 가짜 `AnalysesService` 가 무시되므로
 *   시험이 곧바로 깨진다.
 */
import { RepositoriesService } from './repositories.service';

type Index = ReturnType<
  import('../analyses/analyses.service').AnalysesService['analysisIndex']
>;

const SESSION = {
  userId: 'usr_me',
  githubAccessToken: 'real-token',
  github: { installationId: 77, appInstalled: true, repoSelection: null },
} as never;

function make(index: Index) {
  const github = {
    listInstallationRepos: jest.fn().mockResolvedValue([
      {
        id: 555,
        full_name: 'wooyuel/iac-vuln-demo',
        default_branch: 'main',
        updated_at: '2026-08-20T00:00:00Z',
      },
    ]),
  };
  const analyses = { analysisIndex: jest.fn().mockReturnValue(index) };
  const config = { get: jest.fn().mockReturnValue(undefined) };
  const sessions = { set: jest.fn(), get: jest.fn() };

  return {
    analyses,
    svc: new RepositoriesService(
      github as never,
      config as never,
      sessions as never,
      analyses as never,
    ),
  };
}

function completed(over: Partial<Index[number]> = {}): Index[number] {
  return {
    userId: 'usr_me',
    repositoryId: 'repo_555',
    repository: 'wooyuel/iac-vuln-demo',
    status: 'COMPLETED',
    summary: { confirmedCount: 4, potentialCount: 1 },
    createdAt: '2026-08-20T01:00:00Z',
    updatedAt: '2026-08-20T01:00:00Z',
    ...over,
  };
}

describe('RepositoriesService.list — 분석 이력 반영', () => {
  it('분석한 적 없으면 미분석', async () => {
    const { svc } = make([]);
    const { items } = await svc.list(SESSION, 'sid', { sort: 'updatedAt' });
    expect(items[0].lastAnalysis.status).toBe('NONE');
  });

  it('방금 끝난 분석이 목록에 바로 보인다', async () => {
    const { svc } = make([completed()]);
    const { items } = await svc.list(SESSION, 'sid', { sort: 'updatedAt' });
    expect(items[0].lastAnalysis.status).toBe('VULNERABLE');
    expect(items[0].isAnalyzable).toBe('true');
  });

  it('**분석을 관리하는 쪽에 묻는다** (저장소를 직접 읽지 않는다)', async () => {
    // SQLite 가 꺼져 있어도 목록이 맞으려면 이 경로여야 한다.
    const { svc, analyses } = make([completed()]);
    await svc.list(SESSION, 'sid', { sort: 'updatedAt' });
    expect(analyses.analysisIndex).toHaveBeenCalled();
  });

  it('남의 분석은 내 목록에 나오지 않는다', async () => {
    const { svc } = make([completed({ userId: 'usr_someone_else' })]);
    const { items } = await svc.list(SESSION, 'sid', { sort: 'updatedAt' });
    expect(items[0].lastAnalysis.status).toBe('NONE');
  });

  it('다른 레포의 분석을 끌어오지 않는다', async () => {
    const { svc } = make([
      completed({ repositoryId: 'repo_999', repository: 'wooyuel/other' }),
    ]);
    const { items } = await svc.list(SESSION, 'sid', { sort: 'updatedAt' });
    expect(items[0].lastAnalysis.status).toBe('NONE');
  });
});
