import type { IsmsPControlResult } from '../api/types';
import { reportStatusLabel } from '../ismsp-model';
import { CoverageBadge, StatusBadge } from './ismsp-badges';

interface Props {
  items: IsmsPControlResult[];
  /** 자동 판정 대상이 아닌(NONE) 항목 수 — 기본 목록에서 제외된 건수. */
  notApplicableCount: number;
  includeNotApplicable: boolean;
  onToggleNotApplicable: (v: boolean) => void;
  onSelect: (controlId: string) => void;
}

/** 우선 확인이 필요한 항목 — NEEDS_REVIEW · INSUFFICIENT_EVIDENCE 만 모아 노출. */
export function IsmsPActionItems({
  items,
  notApplicableCount,
  includeNotApplicable,
  onToggleNotApplicable,
  onSelect,
}: Props) {
  return (
    <section className="pm-report-actions">
      <div className="flex items-center gap-2.5 mb-1.5">
        <h3 className="bp-label whitespace-nowrap">
          추가 확인이 필요한 자동 분석 항목
        </h3>
        <span className="bp-fig tabular-nums">{items.length}</span>
        <span className="h-px flex-1 bg-slate-200" aria-hidden />
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <p className="text-xs text-slate-400">
          상단 <span className="text-slate-500">조치 필요</span> 카드(위반 확정)와 별개로, 검토
          필요·근거 부족까지 포함해 담당자가 확인할 항목입니다. 자동 분석 범위가 넓고 위험
          신호가 탐지된 항목부터 정렬됩니다.
        </p>
        {notApplicableCount > 0 && (
          <label className="flex items-center gap-1.5 text-xs text-slate-400 cursor-pointer">
            <input
              type="checkbox"
              checked={includeNotApplicable}
              onChange={(e) => onToggleNotApplicable(e.target.checked)}
              className="accent-slate-900"
            />
            자동 판정 대상이 아닌 항목 {notApplicableCount}건 포함
          </label>
        )}
      </div>

      {!includeNotApplicable && notApplicableCount > 0 && (
        <p className="text-[11px] text-slate-400 mb-2">
          자동 판정 대상이 아닌 {notApplicableCount}개 항목은 담당자 증적 확인만 필요하여
          기본 목록에서 제외했습니다.
        </p>
      )}

      {items.length === 0 ? (
        <div className="border border-emerald-300 bg-emerald-50 p-8 text-center rounded-sm">
          <p className="text-emerald-800 font-bold text-sm">확인이 필요한 항목 없음</p>
          <p className="text-slate-400 text-xs mt-1">
            검토 필요·증적 부족으로 판정된 항목이 없습니다.
          </p>
        </div>
      ) : (
        <ul className="border-t border-slate-200">
          {items.map((c) => (
            <li key={c.controlId}>
              <button
                onClick={() => onSelect(c.controlId)}
                className="w-full text-left bg-white border-b border-l-[3px] border-l-transparent border-slate-200 px-3.5 py-3 hover:border-l-slate-900 hover:bg-slate-50/60 transition-colors"
              >
                <div className="flex items-center gap-1.5 mb-1.5 flex-wrap">
                  <StatusBadge status={c.status} label={reportStatusLabel(c)} />
                  <CoverageBadge level={c.coverageLevel} />
                  <span className="font-mono text-xs text-slate-400">{c.controlId}</span>
                  <span className="ml-auto bp-fig">상세 →</span>
                </div>
                <div className="text-[13px] font-semibold text-slate-800">{c.controlNameKo}</div>
                <p className="text-xs text-slate-500 mt-1 leading-relaxed">
                  {c.remediationKo ?? c.judgmentReasonKo}
                </p>
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
