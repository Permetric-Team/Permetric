/** ISMS-P 전용 배지 — 기존 shared/ui/result-ui.tsx 배지와 동일한 형태·팔레트. */
import {
  COVERAGE_BADGE,
  COVERAGE_HINT,
  COVERAGE_LABEL,
  STATUS_BADGE,
  STATUS_LABEL,
} from '../ismsp-model';
import type { IsmsPCoverageLevel, IsmsPFindingRole, IsmsPStatus } from '../api/types';

/**
 * 판정 상태 배지 — SATISFIED/NEEDS_REVIEW/INSUFFICIENT_EVIDENCE.
 *
 * label을 넘기면 그 문구를 그대로 쓴다(예: reportStatusLabel로 ACTION_REQUIRED
 * 항목을 '조치 필요'로 구분 표시). 생략 시 기존처럼 STATUS_LABEL[status]를 쓴다.
 */
export function StatusBadge({ status, label }: { status: IsmsPStatus; label?: string }) {
  return (
    <span
      className={`bp-tag ${STATUS_BADGE[status]}`}
    >
      {label ?? STATUS_LABEL[status]}
    </span>
  );
}

/** 자동 판정 범위 배지 — FULL/PARTIAL/REFERENCE_ONLY/NONE. */
export function CoverageBadge({ level }: { level: IsmsPCoverageLevel }) {
  return (
    <span
      title={COVERAGE_HINT[level]}
      className={`bp-tag border ${COVERAGE_BADGE[level]}`}
    >
      {COVERAGE_LABEL[level]}
    </span>
  );
}

/** finding 역할 배지 — PRIMARY=판정 근거, REFERENCE=참고 신호. */
export function FindingRoleBadge({ role }: { role: IsmsPFindingRole }) {
  const primary = role === 'PRIMARY';
  return (
    <span
      title={primary ? '판정 근거로 사용된 finding' : '참고 신호로만 연결된 finding'}
      className={`bp-tag border ${
        primary
          ? 'bg-indigo-50 text-indigo-800 border-indigo-300'
          : 'bg-slate-100 text-slate-600 border-slate-200'
      }`}
    >
      {primary ? '판정 근거' : '참고'}
    </span>
  );
}

/** 위험 신호 탐지 여부 — true/false/null(미수행) 3분기. */
export function RiskSignal({
  detected,
  status,
}: {
  detected: boolean | null;
  status?: IsmsPStatus;
}) {
  if (detected === null) {
    return <span className="text-xs text-slate-400">탐지 미수행</span>;
  }
  if (!detected) {
    return <span className="text-xs text-emerald-700">위험 신호 없음</span>;
  }
  // 위험 신호가 있어도, 판정이 확정(NEEDS_REVIEW)인지 보류인지에 따라 성격이 다름.
  // 확정 = 조치 필요(강조), 보류 = 참고 신호(이 항목의 판정 근거는 아님).
  if (status === 'NEEDS_REVIEW') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs text-amber-800 font-bold">
        <span className="w-2 h-2 bg-amber-600" aria-hidden />
        위반 확정
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-slate-500">
      <span className="w-2 h-2 border border-slate-400" aria-hidden />
      참고 위험 신호
    </span>
  );
}

/** 심각도 배지 — 위험도는 레드 계열로 통일(판정 상태 앰버와 구분). */
export function SeverityTag({ level }: { level: string }) {
  const map: Record<string, string> = {
    critical: 'bg-red-500 text-white border border-red-500',
    high: 'bg-red-50 text-red-700 border border-red-400',
    medium: 'bg-orange-50 text-orange-800 border border-orange-300',
    low: 'bg-slate-100 text-slate-600 border border-slate-200',
  };
  return (
    <span
      className={`bp-tag font-mono uppercase ${map[level] ?? 'bg-slate-100 text-slate-600 border border-slate-200'}`}
    >
      {level}
    </span>
  );
}
