import type { IsmsPControlResult } from '../api/types';
import {
  VIEW_CATEGORY_LABEL,
  VIEW_CATEGORY_ORDER,
  reportStatusLabel,
  summarizeRationale,
  type ViewCategory,
} from '../ismsp-model';
import { CoverageBadge, RiskSignal, StatusBadge } from './ismsp-badges';

interface Props {
  controls: IsmsPControlResult[];
  totalCount: number;
  category: ViewCategory;
  keyword: string;
  categoryCounts: Record<ViewCategory, number>;
  onCategoryChange: (c: ViewCategory) => void;
  onKeywordChange: (kw: string) => void;
  selectedId: string | null;
  onSelect: (controlId: string) => void;
}

export function IsmsPControlTable({
  controls,
  totalCount,
  category,
  keyword,
  categoryCounts,
  onCategoryChange,
  onKeywordChange,
  selectedId,
  onSelect,
}: Props) {
  return (
    <section className="pm-report-controls mb-6">
      <div className="flex items-center gap-2.5 mb-3">
        <h3 className="bp-label whitespace-nowrap">ISMS-P 항목 목록</h3>
        <span className="bp-fig tabular-nums">
          {controls.length} / {totalCount}
        </span>
        <span className="h-px flex-1 bg-slate-200" aria-hidden />
      </div>

      {/* 필터 — Pill 칩(단일 선택). 상단 카드와 동일 순서·용어 공유(요구사항 4·5·13) */}
      <div className="pm-report-filters flex flex-wrap items-center gap-1.5 mb-3">
        {VIEW_CATEGORY_ORDER.map((cat) => {
          const active = category === cat;
          return (
            <button
              key={cat}
              type="button"
              onClick={() => onCategoryChange(cat)}
              aria-pressed={active}
              className={`text-xs px-3 py-1.5 border rounded-sm transition-colors ${
                active
                  ? 'border-slate-900 bg-slate-900 text-white font-bold'
                  : 'border-slate-200 bg-white text-slate-600 hover:border-slate-400'
              }`}
            >
              {VIEW_CATEGORY_LABEL[cat]}
              <span className={`ml-1.5 font-mono tabular-nums ${active ? 'text-slate-300' : 'text-slate-400'}`}>
                {categoryCounts[cat]}
              </span>
            </button>
          );
        })}
      </div>

      {/* 검색 */}
      <div className="mb-3">
        <input
          value={keyword}
          onChange={(e) => onKeywordChange(e.target.value)}
          placeholder="항목 코드 또는 항목명 검색"
          aria-label="ISMS-P 항목 검색"
          className="w-full text-sm px-3 py-2 rounded-sm border border-slate-200 bg-white placeholder:text-slate-400 focus:outline-none focus:border-slate-900"
        />
      </div>

      <div className="pm-report-table bg-white border border-slate-200">
        <div className="overflow-x-auto">
          <table className="bp-table w-full text-sm">
            <thead>
              <tr>
                <Th className="w-[22%]">항목</Th>
                <Th className="w-[9%]">판정 상태</Th>
                <Th className="w-[10%]">자동 분석 범위</Th>
                <Th>판정 근거 요약</Th>
                <Th className="w-[14%]">연결 위험 · Finding</Th>
                <Th className="w-[9%] text-right">증적</Th>
                <Th className="w-[8%] text-right">상세</Th>
              </tr>
            </thead>
            <tbody>
              {controls.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center">
                    <p className="text-sm text-slate-500">조건에 맞는 항목이 없습니다.</p>
                    <p className="text-xs text-slate-400 mt-1">
                      검색어나 필터를 변경해 보세요.
                    </p>
                  </td>
                </tr>
              )}
              {controls.map((c) => {
                const active = selectedId === c.controlId;
                const evidenceCount = c.requiredEvidence.length;
                return (
                  <tr
                    key={c.controlId}
                    data-selected={active}
                    onClick={() => onSelect(c.controlId)}
                    className={`cursor-pointer ${
                      active ? 'bg-slate-50 outline outline-1 -outline-offset-1 outline-slate-900' : ''
                    }`}
                  >
                    <td className="align-top">
                      <div className="font-mono text-[11px] text-slate-400">{c.controlId}</div>
                      <div className="text-[13px] text-slate-800 font-semibold leading-snug">
                        {c.controlNameKo}
                      </div>
                    </td>
                    <td className="align-top">
                      <StatusBadge status={c.status} label={reportStatusLabel(c)} />
                    </td>
                    <td className="align-top">
                      <CoverageBadge level={c.coverageLevel} />
                    </td>
                    <td className="align-top">
                      <p className="text-xs text-slate-600 leading-relaxed line-clamp-2">
                        {summarizeRationale(c)}
                      </p>
                      {c.inputAssessment.state === 'MISSING' &&
                        c.inputAssessment.missingInputs.length > 0 && (
                          <p className="text-[11px] text-amber-700 mt-1">
                            입력 부족: {c.inputAssessment.missingInputs.join(', ')}
                          </p>
                        )}
                    </td>
                    <td className="align-top">
                      <RiskSignal detected={c.relatedRiskDetected} status={c.status} />
                      {c.findings.length > 0 && (
                        <div className="text-[11px] text-slate-400 mt-0.5">
                          Finding {c.findings.length}건
                        </div>
                      )}
                    </td>
                    <td className="align-top text-right">
                      {evidenceCount > 0 ? (
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelect(c.controlId);
                          }}
                          className="text-xs text-indigo-700 underline hover:text-slate-900"
                        >
                          증적 {evidenceCount}
                        </button>
                      ) : (
                        <span className="text-xs text-slate-300">—</span>
                      )}
                    </td>
                    <td className="align-top text-right">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelect(c.controlId);
                        }}
                        className="bp-fig hover:text-slate-900 transition-colors"
                      >
                        상세 →
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}

function Th({ children, className = '' }: { children: React.ReactNode; className?: string }) {
  return (
    <th className={className}>
      {children}
    </th>
  );
}
