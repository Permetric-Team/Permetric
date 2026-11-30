/**
 * ISMS-P export row-flattening layer.
 *
 * Converts the nested `IsmsPReport` shape into flat rows that CSV/XLSX
 * builders can consume directly. No UI, no export libraries here —
 * this is the shared foundation both formats build on.
 *
 * Invariant (CLAUDE.md / handoff doc): judgment fields (status / coverageLevel /
 * relatedRiskDetected) are never recomputed here — only relabeled to Korean.
 * 공통 라벨은 `ismsp-model.ts`의 정의를 재사용한다(정렬 규칙 `compareControlId`
 * 포함) — 화면과 파일 용어가 갈라지지 않도록. `riskDetectedLabel`·`FINDING_ROLE_LABEL`처럼
 * 이 파일 고유의 값은 여기서 직접 정의한다.
 *
 * `decisionTrace` is intentionally excluded from finding rows — it is a step
 * array and does not fit a single cell. If it's needed later, add a separate
 * sheet rather than flattening it here.
 */
import type { IsmsPControlResult, IsmsPFindingRole } from '../api/types';
import {
  COVERAGE_LABEL,
  EXPLANATION_SOURCE_LABEL,
  INPUT_STATE_LABEL,
  compareControlId,
  isAutoAnalyzed,
  reportStatusLabel,
} from '../ismsp-model';

/** 배열 필드를 셀 안에서 표현하기 위한 구분자(줄바꿈 병합). */
const LIST_JOIN = '\n';

const FINDING_ROLE_LABEL: Record<IsmsPFindingRole, string> = {
  PRIMARY: '판정 근거',
  REFERENCE: '참고',
};

/** true=탐지, false=탐지했으나 없음, null=탐지 자체 미수행. */
function riskDetectedLabel(value: boolean | null): string {
  if (value === true) return '탐지';
  if (value === false) return '없음';
  return '미수행';
}

/** 배열을 표시용 문자열로 합친다. 빈/누락 배열은 빈 문자열(표에서는 자연스러운 표현). */
function joinList(items: readonly string[] | null | undefined): string {
  if (!items || items.length === 0) return '';
  return items.join(LIST_JOIN);
}

/** 시트 1(통제항목) 한 행. 컬럼 순서는 값 순서와 동일하게 유지한다. */
export interface ControlRow {
  controlId: string;
  controlNameKo: string;
  coverageLevel: string;
  status: string;
  relatedRiskDetected: string;
  inputState: string;
  missingInputs: string;
  autoScopeChecked: string;
  autoScopeResult: string;
  judgmentReasonKo: string;
  explanationKo: string;
  explanationSource: string;
  remediationKo: string;
  manualCheckpoints: string;
  requiredEvidence: string;
  relatedRegulations: string;
  findingsCount: number;
}

/** 시트 1 컬럼 헤더(한국어, 화면과 동일 용어). ControlRow 필드 순서와 반드시 일치시킬 것. */
export const CONTROL_ROW_HEADERS: Record<keyof ControlRow, string> = {
  controlId: '통제항목 ID',
  controlNameKo: '통제항목명',
  coverageLevel: '자동화 범위',
  status: '판정',
  relatedRiskDetected: '위험 탐지',
  inputState: '입력 상태',
  missingInputs: '누락 입력',
  autoScopeChecked: '자동 확인 내용',
  autoScopeResult: '자동 확인 결과',
  judgmentReasonKo: '판정 이유',
  explanationKo: '설명',
  explanationSource: '설명 생성 방식',
  remediationKo: '개선 권고',
  manualCheckpoints: '수동 점검항목',
  requiredEvidence: '필요 증적',
  relatedRegulations: '관련 법규',
  findingsCount: '탐지 건수',
};

/** 시트 3(탐지결과) 한 행. */
export interface FindingRow {
  controlId: string;
  role: string;
  findingId: string;
  rule: string;
  titleKo: string;
  tier: string;
  severity: string;
  principal: string;
  resources: string;
  actions: string;
  evidenceStandard: string;
  evidenceTechnique: string;
  evidenceSourceType: string;
}

export const FINDING_ROW_HEADERS: Record<keyof FindingRow, string> = {
  controlId: '통제항목 ID',
  role: '역할',
  findingId: '탐지 ID',
  rule: '룰',
  titleKo: '제목',
  tier: '티어',
  severity: '심각도',
  principal: '주체',
  resources: '리소스',
  actions: '액션',
  evidenceStandard: '근거 표준',
  evidenceTechnique: '기법',
  evidenceSourceType: '출처',
};

/** controlId 오름차순 정렬(화면과 동일 규칙). */
function sortedControls(controls: readonly IsmsPControlResult[]): IsmsPControlResult[] {
  return controls.slice().sort((a, b) => compareControlId(a.controlId, b.controlId));
}

/** IsmsPReport.controls → 시트 1용 행 배열. 101개 전부(NONE 87개 포함) 변환한다. */
export function buildControlRows(controls: readonly IsmsPControlResult[]): ControlRow[] {
  return sortedControls(controls).map((c) => ({
    controlId: c.controlId,
    controlNameKo: c.controlNameKo,
    coverageLevel: COVERAGE_LABEL[c.coverageLevel],
    status: reportStatusLabel(c),
    relatedRiskDetected: riskDetectedLabel(c.relatedRiskDetected),
    inputState: INPUT_STATE_LABEL[c.inputAssessment.state],
    missingInputs: joinList(c.inputAssessment.missingInputs),
    autoScopeChecked: c.autoScope?.checkedKo ?? '',
    autoScopeResult: c.autoScope?.resultKo ?? '',
    judgmentReasonKo: c.judgmentReasonKo,
    explanationKo: c.explanationKo ?? '',
    explanationSource: c.explanationSource ? EXPLANATION_SOURCE_LABEL[c.explanationSource] : '',
    remediationKo: c.remediationKo ?? '',
    manualCheckpoints: joinList(c.manualCheckpoints),
    requiredEvidence: joinList(c.requiredEvidence),
    relatedRegulations: joinList(c.relatedRegulations),
    findingsCount: c.riskCount ?? c.findings.length,
  }));
}

/**
 * IsmsPReport.controls → "자동분석 결과" 시트용 행 배열.
 *
 * 시트 1(통제항목)과 컬럼 구성은 완전히 동일하고, isAutoAnalyzed(coverageLevel
 * !== 'NONE')로 걸러진 항목만 담는다(101개 중 14개). 화면의 AUTO_ALL 카테고리와
 * 같은 정의를 재사용하므로 화면·파일 수치가 어긋나지 않는다.
 */
export function buildAutoAnalyzedControlRows(
  controls: readonly IsmsPControlResult[],
): ControlRow[] {
  return buildControlRows(controls.filter(isAutoAnalyzed));
}

/** IsmsPReport.controls → 시트 3용 행 배열(controlId로 시트 1과 연결). */
export function buildFindingRows(controls: readonly IsmsPControlResult[]): FindingRow[] {
  const rows: FindingRow[] = [];
  for (const c of sortedControls(controls)) {
    for (const f of c.findings) {
      rows.push({
        controlId: c.controlId,
        role: FINDING_ROLE_LABEL[f.role],
        findingId: f.id,
        rule: f.rule,
        titleKo: f.titleKo,
        tier: f.tier,
        severity: f.severity,
        principal: f.principal,
        resources: joinList(f.resources),
        actions: joinList(f.actions),
        evidenceStandard: f.evidence.standard,
        evidenceTechnique: f.evidence.technique ?? '',
        evidenceSourceType: f.evidence.sourceType,
      });
    }
  }
  return rows;
}
