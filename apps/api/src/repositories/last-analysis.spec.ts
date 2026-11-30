/**
 * 레포 목록의 분석 상태 — **분석한 레포가 "미분석" 으로 뜨면 안 된다.**
 *
 * 무엇이 잘못됐었나:
 *   `toDto()` 가 저장된 분석을 한 번도 보지 않고 개발용 하드코딩표만
 *   뒤졌다. 실제 GitHub 레포는 그 표에 없으므로, 몇 번을 분석하든
 *   목록은 영원히 "미분석 · 확인 필요" 였다.
 */
import {
  repoAnalysisView,
  statusOfSummary,
  type AnalysisLike,
} from './last-analysis';

const REPO = { id: 'repo_1', fullName: 'wooyuel/terraform-code' };
const ME = 'user-me';

function analysis(over: Partial<AnalysisLike> = {}): AnalysisLike {
  return {
    userId: ME,
    repositoryId: REPO.id,
    repository: REPO.fullName,
    status: 'COMPLETED',
    summary: { confirmedCount: 0, potentialCount: 0 },
    createdAt: '2026-08-01T00:00:00Z',
    updatedAt: '2026-08-01T00:10:00Z',
    ...over,
  };
}

describe('statusOfSummary', () => {
  it('확정 위반이 있으면 취약', () => {
    expect(statusOfSummary({ confirmedCount: 3, potentialCount: 0 })).toBe(
      'VULNERABLE',
    );
  });

  it('검토 필요만 있으면 검토 필요', () => {
    expect(statusOfSummary({ confirmedCount: 0, potentialCount: 2 })).toBe(
      'REVIEW',
    );
  });

  it('둘 다 없으면 안전', () => {
    expect(statusOfSummary({ confirmedCount: 0, potentialCount: 0 })).toBe(
      'SAFE',
    );
  });

  it('확정 위반은 검토 필요 수와 견주지 않는다', () => {
    // 증명된 위반 1건이 "아마도" 99건에 밀리면 안 된다.
    expect(statusOfSummary({ confirmedCount: 1, potentialCount: 99 })).toBe(
      'VULNERABLE',
    );
  });

  it('값이 없거나 이상하면 0으로 본다', () => {
    expect(statusOfSummary({})).toBe('SAFE');
    expect(statusOfSummary({ confirmedCount: null, potentialCount: 'x' })).toBe(
      'SAFE',
    );
    expect(statusOfSummary({ confirmedCount: NaN })).toBe('SAFE');
  });
});

describe('repoAnalysisView', () => {
  it('분석한 적 없으면 미분석', () => {
    expect(repoAnalysisView(REPO, [], ME)).toEqual({
      lastAnalysis: { status: 'NONE', analyzedAt: null },
      isAnalyzable: 'unknown',
      analyzabilityCheckedAt: null,
    });
  });

  it('분석을 마쳤으면 미분석이 아니다', () => {
    const view = repoAnalysisView(
      REPO,
      [analysis({ summary: { confirmedCount: 5 } })],
      ME,
    );
    expect(view.lastAnalysis.status).toBe('VULNERABLE');
    expect(view.lastAnalysis.analyzedAt).toBe('2026-08-01T00:10:00Z');
  });

  it('분석을 마쳤으면 분석 가능함이 증명된 것이다', () => {
    // "확인 필요" 로 남겨두면, 이미 분석해본 레포를 매번 다시 의심하게 된다.
    expect(repoAnalysisView(REPO, [analysis()], ME).isAnalyzable).toBe('true');
  });

  it('가장 최근 완료본을 쓴다', () => {
    const view = repoAnalysisView(
      REPO,
      [
        analysis({ updatedAt: '2026-08-01T00:00:00Z', summary: { confirmedCount: 9 } }),
        analysis({ updatedAt: '2026-08-05T00:00:00Z', summary: { potentialCount: 1 } }),
      ],
      ME,
    );
    expect(view.lastAnalysis.status).toBe('REVIEW');
    expect(view.lastAnalysis.analyzedAt).toBe('2026-08-05T00:00:00Z');
  });

  it('진행 중인 분석이 있어도 지난 완료본을 보여준다', () => {
    // 재분석을 눌렀다고 이전 결과가 사라진 것처럼 보이면 안 된다.
    const view = repoAnalysisView(
      REPO,
      [
        analysis({ status: 'DETECTION', updatedAt: '2026-08-09T00:00:00Z', summary: {} }),
        analysis({ updatedAt: '2026-08-05T00:00:00Z', summary: { confirmedCount: 2 } }),
      ],
      ME,
    );
    expect(view.lastAnalysis.status).toBe('VULNERABLE');
  });

  it('Terraform 이 없어 분석 불가였으면 그렇게 말한다', () => {
    const view = repoAnalysisView(
      REPO,
      [analysis({ status: 'UNSUPPORTED', summary: {} })],
      ME,
    );
    expect(view.isAnalyzable).toBe('false');
    expect(view.lastAnalysis.status).toBe('NONE');
  });

  it('실패는 분석 불가가 아니다', () => {
    // 네트워크·토큰 만료로도 실패한다. 실패를 "이 레포는 분석 못 함" 으로
    // 굳혀버리면 사용자는 다시 시도할 생각을 하지 않는다.
    const view = repoAnalysisView(
      REPO,
      [analysis({ status: 'FAILED', summary: {} })],
      ME,
    );
    expect(view.isAnalyzable).toBe('unknown');
  });

  it('**남의 분석은 절대 보이지 않는다**', () => {
    const view = repoAnalysisView(
      REPO,
      [analysis({ userId: 'someone-else', summary: { confirmedCount: 7 } })],
      ME,
    );
    expect(view.lastAnalysis.status).toBe('NONE');
    expect(view.isAnalyzable).toBe('unknown');
  });

  it('다른 레포의 분석을 끌어오지 않는다', () => {
    const view = repoAnalysisView(
      REPO,
      [
        analysis({
          repositoryId: 'repo_999',
          repository: 'wooyuel/other',
          summary: { confirmedCount: 7 },
        }),
      ],
      ME,
    );
    expect(view.lastAnalysis.status).toBe('NONE');
  });

  it('레포 ID 가 없던 옛 기록은 이름으로 잇는다', () => {
    const view = repoAnalysisView(
      REPO,
      [analysis({ repositoryId: '', summary: { confirmedCount: 1 } })],
      ME,
    );
    expect(view.lastAnalysis.status).toBe('VULNERABLE');
  });
});
