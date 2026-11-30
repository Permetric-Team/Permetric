/**
 * ISMS-P 보고서 타입 — packages/contracts/openapi.yaml 의 IsmsP* 스키마와 1:1 대응.
 * 계약 단일 출처 원칙에 따라, 계약이 바뀌면 이 파일이 아니라 openapi.yaml을 먼저 수정한다.
 */

/** 항목의 자동화 범위(정적 매핑, 런타임 불변). */
export type IsmsPCoverageLevel = 'FULL' | 'PARTIAL' | 'REFERENCE_ONLY' | 'NONE';

/** 통제항목 판정 결과(런타임). SATISFIED는 coverageLevel=FULL에서만 가능. */
export type IsmsPStatus = 'SATISFIED' | 'NEEDS_REVIEW' | 'INSUFFICIENT_EVIDENCE';

/** 판정에 필요한 입력의 가용성. */
export type IsmsPInputState = 'AVAILABLE' | 'MISSING' | 'NOT_APPLICABLE';

/** PRIMARY=판정 근거, REFERENCE=참고 신호. */
export type IsmsPFindingRole = 'PRIMARY' | 'REFERENCE';

/** explanationKo 생성 방식. */
export type IsmsPExplanationSource = 'LLM' | 'TEMPLATE' | 'FALLBACK';

export interface IsmsPInputAssessment {
  state: IsmsPInputState;
  /** state=MISSING일 때 부족한 입력 목록(예 CloudTrail). */
  missingInputs: string[];
}

/** 자동 확인분 요약(FULL/PARTIAL에서만 non-null). */
export interface IsmsPAutoScope {
  checkedKo: string;
  detectorsUsed: string[];
  resultKo: string;
}

export interface IsmsPDecisionTraceStep {
  check: string;
  passed: boolean;
  detail?: string;
}

/** finding에 부착된 표준 근거(정적 KB). */
export interface IsmsPEvidence {
  standard: string;
  technique?: string | null;
  sourceType: string;
}

export interface IsmsPFinding {
  role: IsmsPFindingRole;
  id: string;
  /** 엔진 detector rule ID. */
  rule: string;
  titleKo: string;
  tier: string;
  severity: string;
  /** Terraform 주소(예 aws_iam_role.app). */
  principal: string;
  resources: string[];
  actions: string[];
  /** REFERENCE role은 빈 배열일 수 있음. */
  decisionTrace?: IsmsPDecisionTraceStep[];
  evidence: IsmsPEvidence;
}

/** ISMS-P 통제항목 1개의 판정 결과. 101개 전체가 동일 스키마. */
export interface IsmsPControlResult {
  controlId: string;
  controlNameKo: string;
  coverageLevel: IsmsPCoverageLevel;
  status: IsmsPStatus;
  /** true=탐지, false=탐지했으나 없음, null=탐지 자체 미수행. */
  relatedRiskDetected: boolean | null;
  inputAssessment: IsmsPInputAssessment;
  autoScope?: IsmsPAutoScope | null;
  findings: IsmsPFinding[];
  /**
   * 판정에 사용된 위반/위험 신호 건수(예 D27-USAGE 기반 CloudTrail 미사용 위험).
   * findings에 담기지 않는 위험까지 포함한 정확한 건수의 단일 소스 —
   * autoScope.resultKo·judgmentReasonKo·explanationKo가 모두 이 값을 참조한다.
   * D27-USAGE를 쓰지 않는 통제는 null(findings.length를 그대로 사용).
   */
  riskCount: number | null;
  /** 룰 기반 판정 이유(결정론, 엔진이 생성). */
  judgmentReasonKo: string;
  /** 개선 권고. SATISFIED/NONE이면 null. */
  remediationKo?: string | null;
  manualCheckpoints: string[];
  requiredEvidence: string[];
  relatedRegulations?: string[] | null;
  /** RAG가 채우는 서술. 엔진은 null로 생성. */
  explanationKo: string | null;
  /**
   * explanationKo를 무엇으로 채웠는지(LLM/TEMPLATE/FALLBACK).
   * 계약상 required이며 엔진은 null로 생성한다(explanationKo와 함께 채워짐).
   */
  explanationSource: IsmsPExplanationSource | null;
}

/** 보고서 메타데이터(판정과 분리, 결정론 보존). */
export interface IsmsPReportMetadata {
  analyzedAt: string;
  targetRepo: string;
  commitHash: string;
}

/** ISMS-P 보고서 전체(메타데이터 + 101개 통제항목 결과). */
export interface IsmsPReport {
  metadata: IsmsPReportMetadata;
  /** 101개 통제항목 결과(controlId 오름차순). */
  controls: IsmsPControlResult[];
}

/* ── 화면 전용 타입(계약 외) ────────────────────────────── */

/**
 * 내보내기 옵션 — 클라이언트 전용 상태(서버 페이로드 아님, 계약 밖).
 * PDF_DOWNLOAD는 pdf-builder.ts로 곧장 Blob을 생성해 exportIsmsPReport를
 * 거친다(중간 화면 없는 원클릭 다운로드). includeEvidence/includeExplanation은
 * 타입만 존재 — UI에는 노출하지 않고 항상 true로 고정한다(드롭다운 단순함 유지).
 */
export interface IsmsPExportOptions {
  format: 'DOCX' | 'XLSX' | 'CSV' | 'JSON' | 'PDF_DOWNLOAD';
  includeEvidence: boolean;
  includeExplanation: boolean;
}
