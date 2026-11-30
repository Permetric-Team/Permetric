import type { TraceStep } from '../hooks/use-analysis-results';

/**
 * 판정 배지 — 도면 어휘.
 * CONFIRMED는 실선 테두리(확정선), POTENTIAL은 파선 테두리(가정선).
 * 도면에서 파선은 "아직 확정되지 않은 것"을 뜻한다 — 그 관습을 그대로 쓴다.
 */
export function TierBadge({ tier }: { tier: string }) {
  const conf = tier === 'CONFIRMED';
  return (
    <span
      title={
        conf
          ? '판정 엔진이 확정한 위험 — 독립 검증 상태는 별도로 표시'
          : '미해결 요소로 판정 유보 — 가정선(파선)'
      }
      className={`pm-tier-badge bp-tag ${
        conf
          ? 'border border-emerald-600 bg-emerald-50 text-emerald-800'
          : 'border border-dashed border-amber-500 bg-amber-50 text-amber-800'
      }`}
    >
      {conf ? '확정' : '검토'}
    </span>
  );
}

export function SeverityBadge({ level }: { level: string }) {
  const labels: Record<string, string> = { critical: '치명적', high: '높음', medium: '보통', low: '낮음' };
  const map: Record<string, string> = {
    critical: 'bg-red-500 text-white border border-red-500',
    high: 'bg-orange-500 text-white border border-orange-500',
    medium: 'bg-yellow-600 text-white border border-yellow-600',
    low: 'bg-lime-600 text-white border border-lime-600',
  };
  return (
    <span
      className={`pm-severity-badge pm-severity-badge-${level} bp-tag ${
        map[level] ?? 'bg-slate-500 text-white border border-slate-500'
      }`}
    >
      {labels[level] ?? level}
    </span>
  );
}

export function DecisionTrace({ steps }: { steps: TraceStep[] }) {
  return (
    <ol className="pm-decision-trace relative border-l border-slate-200 pl-4 space-y-2.5">
      {steps.map((t, i) => (
        <li key={i} className="relative">
          {/* 체크 마커 — 괘선 위에 올라앉는다 */}
          <span
            aria-hidden
            className={`absolute -left-[21px] top-[3px] flex h-3.5 w-3.5 items-center justify-center border text-[9px] font-bold leading-none ${
              t.passed
                ? 'border-emerald-600 bg-emerald-50 text-emerald-700'
                : 'border-dashed border-amber-500 bg-amber-50 text-amber-700'
            }`}
          >
            {t.passed ? '✓' : '!'}
          </span>
          <div className="min-w-0">
            <div className="text-sm text-slate-800 leading-snug">{t.check}</div>
            {t.detail && (
              <div className="mt-0.5 break-words font-mono text-[11px] leading-relaxed text-slate-500">
                {t.detail.replaceAll(',', ', ')}
              </div>
            )}
          </div>
        </li>
      ))}
    </ol>
  );
}

/** 증명 검증 배지 — CONFIRMED이고 모든 결정 체크가 통과하면 '검증 통과', 아니면 '판정 유보'. */
export function VerificationBadge({
  tier,
  steps,
}: {
  tier: string;
  steps: TraceStep[];
}) {
  const allPassed = steps.length > 0 && steps.every((s) => s.passed);
  const verified = tier === 'CONFIRMED' && allPassed;
  return (
    <span
      title={
        verified
          ? '결정론 판정의 모든 체크 통과 — 증명 가능(오탐0 지향)'
          : '미해결 요소로 판정 유보 — 숨기지 않고 노출(미탐0 지향)'
      }
      className={`bp-tag border ${
        verified
          ? 'bg-emerald-50 text-emerald-800 border-emerald-300'
          : 'bg-amber-50 text-amber-800 border-dashed border-amber-400'
      }`}
    >
      <span aria-hidden className="font-mono">{verified ? '▣' : '▢'}</span>
      {verified ? '검증 통과' : '판정 유보'}
    </span>
  );
}

/** 독립 검증 배지(D-24) — 판정과 분리된 경로(SMT/교차검증)의 재검증 결과. */
export function IndependentVerifyBadge({
  verification,
}: {
  verification: {
    status: 'VERIFIED' | 'DISAGREEMENT' | 'UNVERIFIED';
    method: 'SMT' | 'CROSS_CHECK' | 'NONE';
    detail: string;
  } | null;
}) {
  if (!verification) return null;
  const { status, method, detail } = verification;
  if (status === 'VERIFIED') {
    const label = method === 'SMT' ? '독립 검증됨 (SMT)' : '독립 검증됨 (교차검증)';
    return (
      <span
        title={`판정 엔진과 분리된 경로로 재검증됨 — ${detail}`}
        className="bp-tag bg-violet-50 text-violet-700 border border-violet-300"
      >
        <span aria-hidden className="font-mono">⧉</span>
        {label}
      </span>
    );
  }
  if (status === 'DISAGREEMENT') {
    return (
      <span
        title={`독립 검사기가 전제를 재도출하지 못함 — soundness 점검 필요: ${detail}`}
        className="bp-tag bg-red-100 text-red-800 border border-red-400"
      >
        <span aria-hidden className="font-mono">⚠</span>
        검증 불일치
      </span>
    );
  }
  return <span title={detail} className="bp-tag border border-slate-300 text-slate-500">미검증</span>;
}

const CITE_COLORS: Record<string, string> = {
  kb: 'bg-indigo-50 text-indigo-800 border-indigo-200',
  catalog: 'bg-violet-50 text-violet-700 border-violet-200',
  policy: 'bg-sky-50 text-sky-800 border-sky-200',
  statement: 'bg-teal-50 text-teal-800 border-teal-200',
  simulation: 'bg-fuchsia-50 text-fuchsia-700 border-fuchsia-200',
};

/** 인용 유형 배지 — 근거 출처(kb/catalog/policy/statement/simulation 등)를 색으로 구분. */
export function CitationBadge({ type }: { type: string }) {
  const cls = CITE_COLORS[type.toLowerCase()] ?? 'bg-slate-100 text-slate-600 border-slate-200';
  return <span className={`bp-tag font-mono border ${cls}`}>{type}</span>;
}

/** 초크포인트 표식 — 도면에서 "여기를 끊으면 아래가 다 끊긴다"는 지시. */
export function ChokepointBadge() {
  return (
    <span
      title="이 지점을 차단하면 통과하는 경로가 전부 끊깁니다"
      className="bp-tag bg-pink-50 text-pink-700 border border-pink-300"
    >
      <span aria-hidden className="font-mono">◆</span>
      초크포인트
    </span>
  );
}

const SEV: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
export function sortFindings<T extends { tier: string; riskLevel: string }>(items: T[]): T[] {
  return items.slice().sort(
    (a, b) =>
      (a.tier === 'CONFIRMED' ? 0 : 1) - (b.tier === 'CONFIRMED' ? 0 : 1) ||
      (SEV[a.riskLevel] ?? 9) - (SEV[b.riskLevel] ?? 9),
  );
}
