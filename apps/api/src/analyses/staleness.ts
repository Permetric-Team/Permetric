/**
 * 신선도 판단의 **순수 부분**.
 *
 * 왜 떼어냈나:
 *   판단 규칙이 GitHub 호출·캐시와 뒤엉켜 있어서 시험하려면 서비스를 통째로
 *   띄워야 했다. 그래서 아무도 시험하지 않았고, 그 사이 "확인하지 못한 것을
 *   최신이라고 보고하는" 결함이 그대로 살아 있었다.
 *
 *   판단은 입력만으로 정해진다. 입출력과 섞을 이유가 없다.
 */

/** 신선도를 **왜** 확인하지 못했는가. `OK` 가 아니면 `isStale` 은 **모름**이다. */
export type StalenessReason =
  | 'OK'
  | 'NOT_COMPLETED'      // 진행 중·실패 — 비교할 기준이 아직 없다
  | 'NO_COMMIT'          // 분석 시점 커밋이 기록되지 않았다
  | 'NO_INSTALLATION'    // GitHub App 미연결(개발 모드 포함) — 물어볼 곳이 없다
  | 'LOOKUP_FAILED';     // 토큰 만료·네트워크 등

export interface Staleness {
  analyzedCommit: string;
  repoCurrentCommit: string | null;
  isStale: boolean;
  commitsBehind: number | null;
  /** 레포 현재 상태를 실제로 확인했는가. `false` 면 `isStale` 은 판정이 아니다. */
  checked: boolean;
  reason: StalenessReason;
}

/** 신선도 판단에 필요한 것만. 레코드 전체를 요구하면 시험이 무거워진다. */
export interface StalenessInput {
  status: string;
  commitSha: string;
  installationId: number;
}

/**
 * 조회를 **시도조차 할 수 없는** 이유가 있으면 그것을, 없으면 `null`.
 *
 * 순서가 의미를 갖는다. 가장 근본적인 결격부터 본다 — 분석이 안 끝났으면
 * 커밋이 없는 것도 당연하므로 `NOT_COMPLETED` 가 먼저다.
 */
export function stalenessBlocker(
  rec: StalenessInput,
): Exclude<StalenessReason, 'OK' | 'LOOKUP_FAILED'> | null {
  if (rec.status !== 'COMPLETED') return 'NOT_COMPLETED';
  if (!rec.commitSha) return 'NO_COMMIT';
  // 개발 모드(installationId = 0)를 포함한다. 물어볼 GitHub 이 없으면
  // 변경 여부를 **알 수 없다.** 예전에는 여기서 조용히 "최신" 이 나갔다.
  if (!rec.installationId) return 'NO_INSTALLATION';
  return null;
}

/** 확인하지 못했다. `isStale: false` 는 "최신"이 아니라 **모름**이라는 뜻. */
export function unknownStaleness(
  analyzedCommit: string,
  reason: StalenessReason,
): Staleness {
  return {
    analyzedCommit,
    repoCurrentCommit: null,
    isStale: false,
    commitsBehind: null,
    checked: false,
    reason,
  };
}

/** 현재 커밋을 실제로 확인했을 때의 판정. */
export function checkedStaleness(
  analyzedCommit: string,
  repoCurrentCommit: string,
): Staleness {
  return {
    analyzedCommit,
    repoCurrentCommit,
    isStale: repoCurrentCommit !== analyzedCommit,
    commitsBehind: null,
    checked: true,
    reason: 'OK',
  };
}
