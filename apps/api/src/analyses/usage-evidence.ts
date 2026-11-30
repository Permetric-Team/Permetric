/**
 * ISMS-P 매퍼에 넘길 usage 증적 판별 — **증적이 없는데 충족으로 판정되는 것을 막는다.**
 *
 * 무엇이 잘못됐었나:
 *   매퍼(`analyzer.ismsp.mapper`)는 `usage_manifest`가 `None`일 때만 입력 부족(MISSING,
 *   fail-closed)으로 처리하고, 빈 리스트(`[]`)는 "usage를 분석했고 위험이 0건"으로 읽어
 *   2.5.6 접근권한 검토를 SATISFIED로 판정한다. 그런데 엔진은 usage가 없어도
 *   `unused_permissions = []`를 내보내고(`evidence/usage.py: compute_unused`), API는
 *   `report.unused_permissions ?? null`로 그대로 넘겼다. `??`는 `[]`를 걸러내지 못한다.
 *   usage가 있어도 분석 대상 주체와 하나도 매칭되지 않으면(`matched=[]`) 같은 `[]`가 나온다.
 *
 * 구분해야 하는 네 가지(엔진 산출물 `usage_manifest`·`unused_permissions` 기준):
 *   NOT_PROVIDED : 사용 기록이 제공되지 않음             → 매퍼 입력 null  (MISSING)
 *   UNMATCHED    : 사용 기록은 있으나 매칭 주체 0개       → 매퍼 입력 null  (MISSING)
 *   NO_RISK      : 유효한 사용 기록 + 위험 신호 없음      → 매퍼 입력 항목 배열(위험 0건)
 *   RISK_FOUND   : 유효한 사용 기록 + 미사용·과다 위험    → 매퍼 입력 항목 배열(위험 N건)
 *
 * 매퍼 입력은 **항상 null 또는 객체 배열**이다. 매칭 요약 객체(usage_manifest)나 문자열을
 * 넘기면 매퍼가 `'str' object has no attribute 'get'`으로 죽어 ISMS-P 보고서·AI 도우미가
 * 500이 됐던 사고가 있었으므로, 여기서 형태를 강제한다(깨진 입력은 fail-closed → null).
 */

export type UsageEvidenceState =
  | 'NOT_PROVIDED'
  | 'UNMATCHED'
  | 'NO_RISK'
  | 'RISK_FOUND';

export interface UsageEvidenceResolution {
  state: UsageEvidenceState;
  /** 매퍼(`usage_manifest` 인자)에 그대로 넘길 값. null이면 입력 부족(MISSING). */
  mapperInput: Array<Record<string, unknown>> | null;
}

/** mapper.py `_USAGE_RISKY_PRIORITIES`와 같은 집합 — 위험 신호로 보는 removalPriority. */
const RISKY_PRIORITIES: ReadonlySet<string> = new Set([
  'CRITICAL_REMOVE',
  'REVIEW',
  'SCOPE_DOWN',
]);

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/**
 * 엔진 report(`unused_permissions`, `usage_manifest`)에서 usage 증적 상태를 판별한다.
 * 순수 함수 — 입력만으로 결정되고 부작용이 없다.
 */
export function resolveUsageEvidence(report: unknown): UsageEvidenceResolution {
  const r = isRecord(report) ? report : {};

  // 엔진은 항상 배열을 내보낸다. 배열이 아니면 신뢰할 수 없는 입력 → 판정하지 않는다.
  if (!Array.isArray(r.unused_permissions)) {
    return { state: 'NOT_PROVIDED', mapperInput: null };
  }
  // 매퍼는 항목을 dict로 읽는다(`u.get(...)`). 객체가 아닌 요소는 버려 500을 원천 차단한다.
  const items = r.unused_permissions.filter(isRecord);
  if (r.unused_permissions.length > 0 && items.length === 0) {
    // 항목이 있었는데 전부 깨져 있다 — "위험 0건"이 아니라 읽을 수 없는 입력이다.
    return { state: 'NOT_PROVIDED', mapperInput: null };
  }
  const manifest = isRecord(r.usage_manifest) ? r.usage_manifest : null;

  // 항목이 있다는 것은 매칭된 주체가 있었다는 뜻이다(엔진은 매칭 주체에 대해서만 항목을
  // 만든다). manifest 필드가 없는 이전 버전 저장 분석도 이 경로로 유효 증적이 된다.
  if (items.length === 0) {
    if (manifest === null) {
      return { state: 'NOT_PROVIDED', mapperInput: null };
    }
    const matched = Array.isArray(manifest.matched) ? manifest.matched : [];
    if (matched.length === 0) {
      // usage는 제출됐지만 분석 대상 주체와 하나도 맞지 않았다. 아무것도 검토하지 않았다.
      return { state: 'UNMATCHED', mapperInput: null };
    }
    // 매칭된 주체가 있고 위험 항목이 없다 → 유효 증적, 위험 없음.
    return { state: 'NO_RISK', mapperInput: [] };
  }

  const risky = items.some(
    (u) =>
      typeof u.removalPriority === 'string' &&
      RISKY_PRIORITIES.has(u.removalPriority),
  );
  return { state: risky ? 'RISK_FOUND' : 'NO_RISK', mapperInput: items };
}
