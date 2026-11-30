/**
 * 레포 목록의 **"이 레포 분석한 적 있나"** 판단.
 *
 * 무엇이 잘못됐었나:
 *   `toDto()` 는 저장된 분석을 **한 번도 보지 않았다.** 개발용 하드코딩표
 *   (`DEV_MOCK_ANALYSIS_STATUS`)만 뒤졌고, 실제 GitHub 레포는 거기 없으니
 *   무조건 이렇게 나갔다.
 *
 *     lastAnalysis: { status: 'NONE' }  →  "미분석"
 *     isAnalyzable: 'unknown'           →  "확인 필요"
 *
 *   즉 몇 번을 분석하든 목록은 영원히 "미분석" 이었다. 화면이 거짓말을
 *   한 것이 아니라, 물어보지 않은 것이다.
 *
 * 왜 순수 함수인가:
 *   판단은 입력만으로 정해진다. GitHub·SQLite 와 얽어두면 시험하려고
 *   서버를 통째로 띄워야 하고, 그러면 아무도 시험하지 않는다. 방금 그런
 *   결함을 하나 고쳤다(`staleness.ts`).
 */

/** 목록 배지가 아는 상태. `repos.tsx` 의 `StatusBadge` 와 같은 어휘다. */
export type RepoAnalysisStatus =
  | 'NONE'        // 분석한 적 없음
  | 'SAFE'        // 분석했고 확정 위반 없음
  | 'REVIEW'      // 검토 필요(POTENTIAL)만 있음
  | 'VULNERABLE'; // 확정 위반(CONFIRMED) 있음

export type Analyzability = 'true' | 'false' | 'unknown';

/** 판단에 필요한 만큼만. 분석 레코드 전체를 요구하면 시험이 무거워진다. */
export interface AnalysisLike {
  userId: string;
  repositoryId: string;
  repository: string;
  status: string;
  summary: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

export interface RepoAnalysisView {
  lastAnalysis: { status: RepoAnalysisStatus; analyzedAt: string | null };
  isAnalyzable: Analyzability;
  analyzabilityCheckedAt: string | null;
}

const NEVER: RepoAnalysisView = {
  lastAnalysis: { status: 'NONE', analyzedAt: null },
  isAnalyzable: 'unknown',
  analyzabilityCheckedAt: null,
};

function count(summary: Record<string, unknown>, key: string): number {
  const value = summary?.[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : 0;
}

/**
 * 완료된 분석 하나를 배지 상태로.
 *
 * **확정 위반이 하나라도 있으면 취약이다.** 검토 필요 항목 수와 견주지
 * 않는다 — 증명된 위반은 "아마도" 와 저울에 올릴 것이 아니다.
 */
export function statusOfSummary(
  summary: Record<string, unknown>,
): Exclude<RepoAnalysisStatus, 'NONE'> {
  if (count(summary, 'confirmedCount') > 0) return 'VULNERABLE';
  if (count(summary, 'potentialCount') > 0) return 'REVIEW';
  return 'SAFE';
}

/** 이 분석이 저 레포의 것인가. ID 가 원칙이고 이름은 보조다(ID 는 이름이 바뀌어도 같다). */
function isForRepo(
  a: AnalysisLike,
  repo: { id: string; fullName: string },
): boolean {
  if (a.repositoryId) return a.repositoryId === repo.id;
  return a.repository === repo.fullName;
}

/** 최근 것이 앞. 갱신 시각이 같으면 생성 시각으로 가른다. */
function newerFirst(a: AnalysisLike, b: AnalysisLike): number {
  return (
    (b.updatedAt || '').localeCompare(a.updatedAt || '')
    || (b.createdAt || '').localeCompare(a.createdAt || '')
  );
}

/**
 * 이 사용자의 분석 이력에서 레포 하나의 목록 표시를 만든다.
 *
 * **반드시 `userId` 로 먼저 거른다.** 남의 분석 상태가 내 목록에 뜨면
 * 그것만으로도 "저 사람이 이 레포를 분석했다" 는 정보가 새어나간다.
 */
export function repoAnalysisView(
  repo: { id: string; fullName: string },
  analyses: readonly AnalysisLike[],
  userId: string,
): RepoAnalysisView {
  const mine = analyses
    .filter((a) => a.userId === userId && isForRepo(a, repo))
    .sort(newerFirst);

  if (mine.length === 0) return NEVER;

  const done = mine.find((a) => a.status === 'COMPLETED');
  if (done) {
    return {
      lastAnalysis: {
        status: statusOfSummary(done.summary || {}),
        analyzedAt: done.updatedAt || done.createdAt || null,
      },
      // 분석이 실제로 끝났다 — 분석 가능한 레포임이 **증명됐다.**
      isAnalyzable: 'true',
      analyzabilityCheckedAt: done.updatedAt || done.createdAt || null,
    };
  }

  // 끝난 분석이 없다. 가장 최근 시도가 무엇을 말해주는지만 반영한다.
  const latest = mine[0];
  if (latest.status === 'UNSUPPORTED') {
    return {
      lastAnalysis: { status: 'NONE', analyzedAt: null },
      isAnalyzable: 'false',
      analyzabilityCheckedAt: latest.updatedAt || latest.createdAt || null,
    };
  }

  // 실패·취소·진행 중 — 분석 가능 여부를 **알 수 없다.** 실패했다고 해서
  // 분석 불가인 것은 아니다(네트워크·토큰 만료로도 실패한다).
  return NEVER;
}
