/**
 * ISMS-P 화면 도메인 로직 — 라벨/정렬/필터. 렌더링과 분리해 테스트 가능하게 유지.
 */
import type {
  IsmsPControlResult,
  IsmsPCoverageLevel,
  IsmsPExplanationSource,
  IsmsPInputState,
  IsmsPStatus,
} from './api/types';

/** 판정 상태 — API enum 값을 그대로 키로 사용. */
export const STATUS_LABEL: Record<IsmsPStatus, string> = {
  SATISFIED: '충족',
  NEEDS_REVIEW: '검토 필요',
  INSUFFICIENT_EVIDENCE: '증적 부족',
};

/** 도면 팔레트: 충족=제도녹 실선, 검토=오커 파선(가정선), 증적부족=무채색. */
export const STATUS_BADGE: Record<IsmsPStatus, string> = {
  SATISFIED: 'bg-emerald-50 text-emerald-800 border border-emerald-300',
  NEEDS_REVIEW: 'bg-amber-50 text-amber-800 border border-dashed border-amber-400',
  INSUFFICIENT_EVIDENCE: 'bg-slate-100 text-slate-600 border border-slate-300',
};

export const COVERAGE_LABEL: Record<IsmsPCoverageLevel, string> = {
  FULL: '완전 자동',
  PARTIAL: '부분 자동',
  REFERENCE_ONLY: '참고 증적',
  NONE: '자동 판정 제외',
};

export const COVERAGE_BADGE: Record<IsmsPCoverageLevel, string> = {
  FULL: 'bg-indigo-50 text-indigo-800 border-indigo-300',
  PARTIAL: 'bg-sky-50 text-sky-800 border-sky-300',
  REFERENCE_ONLY: 'bg-violet-50 text-violet-700 border-violet-300',
  NONE: 'bg-white text-slate-500 border-dashed border-slate-300',
};

export const COVERAGE_HINT: Record<IsmsPCoverageLevel, string> = {
  FULL: '플랫폼이 완전 자동으로 판정한 항목',
  PARTIAL: '일부만 자동 확인 — 항목 전체 충족 판정 불가',
  REFERENCE_ONLY: '참고 증적만 제공 — 판정은 담당자 검토 필요',
  NONE: '자동 판정 대상이 아닌 항목',
};

export const INPUT_STATE_LABEL: Record<IsmsPInputState, string> = {
  AVAILABLE: '입력 갖춰짐',
  // EVIDENCE_GAP_NOTICE.MISSING_INPUT·ismsp-control-table.tsx의 기존 표기와 통일.
  MISSING: '입력 부족',
  // 안내 문구 제목('자동 판정 대상 아님')과 중복되지 않도록 다르게 표기한다.
  NOT_APPLICABLE: '해당 없음',
};

/**
 * explanationKo 생성 방식 라벨.
 *
 * TEMPLATE은 실패 시 대체값이 아니라 의도된 고정 템플릿(예: coverageLevel=NONE
 * 항목에 항상 동일 문구)이므로 '기본 문구'라 부르지 않는다. '기본 문구'는
 * LLM 생성 실패로 대신 채운 FALLBACK에만 쓴다 — 계약(api-types.ts) 설명과 일치.
 * 드로어·XLSX·CSV가 모두 이 상수 하나를 재사용한다(용어 단일 출처).
 */
export const EXPLANATION_SOURCE_LABEL: Record<IsmsPExplanationSource, string> = {
  LLM: 'LLM 생성',
  TEMPLATE: '템플릿 문구',
  FALLBACK: '대체 문구',
};

export const STATUS_ORDER: IsmsPStatus[] = [
  'SATISFIED',
  'NEEDS_REVIEW',
  'INSUFFICIENT_EVIDENCE',
];

export const COVERAGE_ORDER: IsmsPCoverageLevel[] = [
  'FULL',
  'PARTIAL',
  'REFERENCE_ONLY',
  'NONE',
];

/** explanationKo 미생성 시 공통 안내 문구. */
export const EXPLANATION_EMPTY =
  'AI 설명이 아직 생성되지 않았습니다. 판정 결과와 분석 근거를 확인해 주세요.';

/** controlId 자연 정렬(2.10.2 가 2.5.5 보다 뒤에 오도록). */
export function compareControlId(a: string, b: string): number {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i += 1) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

export function countByStatus(controls: IsmsPControlResult[]): Record<IsmsPStatus, number> {
  const acc: Record<IsmsPStatus, number> = {
    SATISFIED: 0,
    NEEDS_REVIEW: 0,
    INSUFFICIENT_EVIDENCE: 0,
  };
  controls.forEach((c) => {
    acc[c.status] += 1;
  });
  return acc;
}

export interface ControlFilter {
  keyword: string;
  status: IsmsPStatus | 'ALL';
  coverage: IsmsPCoverageLevel | 'ALL';
}

export const EMPTY_FILTER: ControlFilter = {
  keyword: '',
  status: 'ALL',
  coverage: 'ALL',
};

/**
 * 사용자 관점의 항목 분류(뷰 카테고리).
 *
 * status·coverageLevel을 조합한 "성격" 축으로, 상단 카드와 하단 필터가
 * 이 하나의 정의를 공유한다(카드↔필터 순서·의미 일치 보장).
 *
 * - ACTION_REQUIRED : 조치 필요 — 위반 확정(NEEDS_REVIEW + 위험 탐지)만
 * - SATISFIED       : 자동 검증 충족
 * - AUTO_ALL        : IaC 자동 분석 범위 전체(=NONE이 아닌 항목)
 * - MANUAL_ONLY     : 수동 점검 대상(자동 분석 대상 아님, coverage=NONE)
 */
export type ViewCategory =
  | 'ACTION_REQUIRED'
  | 'SATISFIED'
  | 'AUTO_ALL'
  | 'MANUAL_ONLY';

/** 카드·필터 공통 노출 순서(요구사항 4·13: 위아래 동일 구조). */
export const VIEW_CATEGORY_ORDER: ViewCategory[] = [
  'ACTION_REQUIRED',
  'SATISFIED',
  'AUTO_ALL',
  'MANUAL_ONLY',
];

/** 용어 단일 출처(요구사항 13: 화면 전체에서 동일 용어). */
export const VIEW_CATEGORY_LABEL: Record<ViewCategory, string> = {
  ACTION_REQUIRED: '조치 필요',
  SATISFIED: '자동 검증 충족',
  AUTO_ALL: '자동 분석 전체',
  MANUAL_ONLY: '수동 점검 대상',
};

/** 자동 분석 대상인지(=coverageLevel이 NONE이 아님). */
export function isAutoAnalyzed(c: IsmsPControlResult): boolean {
  return c.coverageLevel !== 'NONE';
}

/** 특정 뷰 카테고리에 속하는지. */
export function matchesCategory(c: IsmsPControlResult, cat: ViewCategory): boolean {
  switch (cat) {
    case 'ACTION_REQUIRED':
      // 위반 확정만: 검토 필요(NEEDS_REVIEW) + 실제 위험 탐지(relatedRiskDetected=true).
      // INSUFFICIENT_EVIDENCE(위험 신호 있어도 판정 보류)·입력 부족은 제외 —
      // 카드 숫자가 "보안 위반 건수"로 오해되지 않도록 좁힌다.
      return c.status === 'NEEDS_REVIEW' && c.relatedRiskDetected === true;
    case 'SATISFIED':
      return c.status === 'SATISFIED';
    case 'AUTO_ALL':
      return isAutoAnalyzed(c);
    case 'MANUAL_ONLY':
      return !isAutoAnalyzed(c);
  }
}

/**
 * 참고 위험 신호가 있으나 판정은 보류된 항목인지.
 *
 * relatedRiskDetected=true 이지만 status가 NEEDS_REVIEW가 아닌 경우
 * (대부분 REFERENCE_ONLY). "조치 필요"에는 넣지 않되, 목록에서 배지로 구분한다.
 */
export function hasReferenceRiskSignal(c: IsmsPControlResult): boolean {
  return c.relatedRiskDetected === true && c.status !== 'NEEDS_REVIEW';
}

/**
 * 사용자용 판정 상태 라벨 — ACTION_REQUIRED(위반 확정)면 STATUS_LABEL.NEEDS_REVIEW
 * ('검토 필요') 대신 '조치 필요'로, 참고 위험 신호가 있으면 '참고 신호'로 구분해
 * 보여준다. 화면 표·PDF·DOCX·XLSX·CSV가 모두 이 함수 하나를 재사용한다(용어 단일
 * 출처). status(JSON) 값 자체는 바꾸지 않는다 — 표시 라벨만 다르게 고른다.
 */
export function reportStatusLabel(c: IsmsPControlResult): string {
  if (matchesCategory(c, 'ACTION_REQUIRED')) return VIEW_CATEGORY_LABEL.ACTION_REQUIRED;
  if (c.status === 'SATISFIED') return STATUS_LABEL.SATISFIED;
  if (c.relatedRiskDetected === true) return '참고 신호';
  return STATUS_LABEL[c.status];
}

/** 각 카테고리별 항목 수(카드 표시용). */
export function countByCategory(
  controls: IsmsPControlResult[],
): Record<ViewCategory, number> {
  const acc: Record<ViewCategory, number> = {
    ACTION_REQUIRED: 0,
    SATISFIED: 0,
    AUTO_ALL: 0,
    MANUAL_ONLY: 0,
  };
  for (const c of controls) {
    for (const cat of VIEW_CATEGORY_ORDER) {
      if (matchesCategory(c, cat)) acc[cat] += 1;
    }
  }
  return acc;
}

/** 자동 분석 가능 항목 수(=AUTO_ALL). 범위 안내 문구용. */
export function countAutoAnalyzed(controls: IsmsPControlResult[]): number {
  return controls.filter(isAutoAnalyzed).length;
}

/** remediationKo 없음 → "자동 분석 범위 밖" 안내(실제로 자동 판정 대상이 아닌 항목용). */
export const REMEDIATION_FALLBACK_OUT_OF_SCOPE =
  '본 항목은 자동 분석 범위를 벗어나 개선 권고가 제공되지 않습니다.';

/** remediationKo 없음 → 위반은 확인됐으나 세부 조치 문구가 아직 없는 경우용. */
export const REMEDIATION_FALLBACK_VIOLATION_DETECTED =
  '자동 분석 결과 위반이 확인되었습니다. 세부 개선 조치는 담당자 검토가 필요합니다.';

/**
 * remediationKo가 비어 있을 때 보여줄 안내 문구를 고른다.
 *
 * "자동 분석 범위를 벗어나 권고가 없다"는 문구는 실제로 coverageLevel=NONE 등
 * 자동 분석 대상이 아닌 항목에만 맞다. ACTION_REQUIRED(자동 분석 대상 + 위반 확정,
 * 예: PARTIAL 커버리지에서 위반 탐지)인데 remediationKo만 비어 있는 경우 그 문구를
 * 쓰면 "범위 밖"과 "위반 탐지"가 모순되어 보이므로 별도 문구로 분기한다.
 */
export function remediationFallbackText(c: IsmsPControlResult): string {
  return matchesCategory(c, 'ACTION_REQUIRED')
    ? REMEDIATION_FALLBACK_VIOLATION_DETECTED
    : REMEDIATION_FALLBACK_OUT_OF_SCOPE;
}

/** 항목 코드·항목명 검색 + 상태·자동 판정 범위 필터. */
export function filterControls(
  controls: IsmsPControlResult[],
  filter: ControlFilter,
): IsmsPControlResult[] {
  const kw = filter.keyword.trim().toLowerCase();
  return controls.filter((c) => {
    if (filter.status !== 'ALL' && c.status !== filter.status) return false;
    if (filter.coverage !== 'ALL' && c.coverageLevel !== filter.coverage) return false;
    if (!kw) return true;
    return (
      c.controlId.toLowerCase().includes(kw) ||
      c.controlNameKo.toLowerCase().includes(kw)
    );
  });
}

/** 뷰 카테고리 + 검색어로 필터링(Pill 필터용). */
export function filterByCategory(
  controls: IsmsPControlResult[],
  category: ViewCategory,
  keyword: string,
): IsmsPControlResult[] {
  const kw = keyword.trim().toLowerCase();
  return controls.filter((c) => {
    if (!matchesCategory(c, category)) return false;
    if (!kw) return true;
    return (
      c.controlId.toLowerCase().includes(kw) ||
      c.controlNameKo.toLowerCase().includes(kw)
    );
  });
}

/**
 * 개선 권고 우선순위 — 담당자가 먼저 손대야 하는 순서.
 * 1) 자동 판정 범위가 넓을수록 근거가 확실하므로 먼저(FULL → PARTIAL → REFERENCE_ONLY → NONE)
 * 2) 같은 범위면 위험 신호가 탐지된 항목 먼저
 * 3) 같으면 연결된 finding 많은 순
 * 4) 최종적으로 controlId 오름차순(결정론 보장)
 */
export function sortByPriority(controls: IsmsPControlResult[]): IsmsPControlResult[] {
  const cov = (c: IsmsPControlResult) => COVERAGE_ORDER.indexOf(c.coverageLevel);
  return controls
    .slice()
    .sort(
      (a, b) =>
        cov(a) - cov(b) ||
        Number(b.relatedRiskDetected === true) - Number(a.relatedRiskDetected === true) ||
        b.findings.length - a.findings.length ||
        compareControlId(a.controlId, b.controlId),
    );
}

/**
 * 우선 확인이 필요한 항목(검토 필요 · 증적 부족) 추출.
 *
 * 주의: 이것은 카드의 ACTION_REQUIRED('조치 필요' = 위반 확정만)와 다른 층위다.
 * 여기는 담당자가 살펴볼 항목 전체(NEEDS_REVIEW + INSUFFICIENT_EVIDENCE)로,
 * "위반 건수"가 아니라 "추가 확인 대상"이다.
 *
 * coverageLevel=NONE 항목은 정의상 항상 INSUFFICIENT_EVIDENCE(자동 판정 대상 아님)이므로
 * 기본적으로 제외한다. 포함하면 실제 조치가 필요한 소수 항목이 묻힌다.
 * 인증 전체 범위를 훑어야 할 때만 includeNotApplicable=true 로 호출한다.
 */
export function selectActionItems(
  controls: IsmsPControlResult[],
  includeNotApplicable = false,
): IsmsPControlResult[] {
  return sortByPriority(
    controls.filter(
      (c) =>
        (c.status === 'NEEDS_REVIEW' || c.status === 'INSUFFICIENT_EVIDENCE') &&
        (includeNotApplicable || c.coverageLevel !== 'NONE'),
    ),
  );
}

/** 자동 판정 대상이 아니라 담당자 증적 확인만 필요한 항목 수. */
export function countNotApplicable(controls: IsmsPControlResult[]): number {
  return controls.filter((c) => c.coverageLevel === 'NONE').length;
}

/**
 * 증적 부족 판정의 성격 구분.
 *
 * 같은 INSUFFICIENT_EVIDENCE라도 원인이 다르므로 상세 화면에서 구분해 안내한다.
 * - NOT_APPLICABLE : coverageLevel=NONE. 애초에 자동 판정 대상이 아님(플랫폼 한계 아님).
 * - MISSING_INPUT  : 자동 판정 대상이지만 필요한 입력(예 CloudTrail)이 없어 보류.
 * - MANUAL_REVIEW  : 자동 확인은 했으나 범위가 부분적이라 담당자 확인이 필요.
 * - null           : 증적 부족 상태가 아님(안내 불필요).
 */
export type EvidenceGapKind = 'NOT_APPLICABLE' | 'MISSING_INPUT' | 'MANUAL_REVIEW';

export function classifyEvidenceGap(c: IsmsPControlResult): EvidenceGapKind | null {
  if (c.status !== 'INSUFFICIENT_EVIDENCE') return null;
  if (c.coverageLevel === 'NONE') return 'NOT_APPLICABLE';
  if (c.inputAssessment.state === 'MISSING') return 'MISSING_INPUT';
  return 'MANUAL_REVIEW';
}

export const EVIDENCE_GAP_NOTICE: Record<
  EvidenceGapKind,
  { title: string; body: string }
> = {
  NOT_APPLICABLE: {
    title: '자동 판정 대상 아님',
    body: '이 항목은 IaC 코드로 확인할 수 있는 통제가 아니어서 플랫폼이 판정하지 않습니다. ISMS-P 인증기준 안내서의 해당 항목 확인사항을 기준으로 담당자가 직접 점검해 주세요.',
  },
  MISSING_INPUT: {
    title: '수동 확인 필요 — 입력 부족',
    body: '자동 판정 대상 항목이지만 판정에 필요한 입력이 없어 결과를 보류했습니다. 부족한 입력을 보완하면 자동 판정이 가능합니다.',
  },
  MANUAL_REVIEW: {
    title: '수동 확인 필요 — 부분 자동 확인',
    body: '자동으로 확인 가능한 범위는 점검했으나, 항목 전체를 충족으로 판정하기에는 근거가 부족합니다. 담당자 검토가 필요합니다.',
  },
};

/** 판정 근거 요약 — 목록 셀에 한 줄로 노출. */
export function summarizeRationale(c: IsmsPControlResult): string {
  if (c.autoScope?.resultKo) return `${c.autoScope.resultKo} · ${c.judgmentReasonKo}`;
  return c.judgmentReasonKo;
}

/** 분석 일시 표기(KST). placeholder·파싱 실패 시 원문 그대로. */
export function formatAnalyzedAt(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat('ko-KR', {
    dateStyle: 'medium',
    timeStyle: 'short',
    timeZone: 'Asia/Seoul',
  }).format(d);
}
