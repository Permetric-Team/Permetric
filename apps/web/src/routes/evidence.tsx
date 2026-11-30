import { useEffect, useState } from 'react';
import { useParams, useSearchParams } from 'react-router-dom';
import { useFindings, useEvidence } from '../shared/hooks/use-analysis-results';
import {
  TierBadge,
  SeverityBadge,
  DecisionTrace,
  VerificationBadge,
  CitationBadge,
  sortFindings,
} from '../shared/ui/result-ui';

/**
 * 채팅 RAG 근거 카드에서 `?highlight=<findingId>`로 이동하면
 * 해당 finding을 자동으로 선택하고 스크롤한다.
 */
export function EvidencePage() {
  const { id } = useParams<{ id: string }>();
  const [searchParams] = useSearchParams();
  const highlightId = searchParams.get('highlight');
  const { data } = useFindings(id!);
  const items = sortFindings(data?.items ?? []);
  const [sel, setSel] = useState<string | null>(highlightId ?? items[0]?.findingId ?? null);
  const [srcFilter, setSrcFilter] = useState<string | null>(null);
  const active = sel ?? items[0]?.findingId ?? null;
  const evidence = useEvidence(id!, active);

  const sources = evidence.data?.sources ?? [];
  const srcTypes = Array.from(new Set(sources.map((s) => s.type))).sort();
  const shownSources = srcFilter ? sources.filter((s) => s.type === srcFilter) : sources;

  // 채팅 RAG에서 highlight로 이동한 경우 해당 finding을 선택하고 스크롤한다.
  useEffect(() => {
    if (!highlightId) return;
    const exists = items.some((f) => f.findingId === highlightId);
    if (!exists) return;
    setSel(highlightId);
    const timer = window.setTimeout(() => {
      document
        .getElementById(`evidence-${highlightId}`)
        ?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }, 100);
    return () => window.clearTimeout(timer);
  }, [highlightId, items]);

  // highlight 없이 일반 진입한 경우, 비동기로 로드된 첫 항목을 선택한다.
  useEffect(() => {
    if (highlightId || sel || items.length === 0) return;
    setSel(items[0].findingId);
  }, [highlightId, items, sel]);

  return (
    <div className="pm-evidence-page grid grid-cols-1 md:grid-cols-[240px_1fr] gap-5">
      {/* 색인(index) — 도면 목록 */}
      <div>
        <div className="bp-label mb-2.5">색인</div>
        <ul className="border-t border-slate-200">
          {items.map((f, i) => (
            <li key={f.findingId} id={`evidence-${f.findingId}`}>
              <button
                onClick={() => setSel(f.findingId)}
                aria-pressed={active === f.findingId}
                className={`w-full text-left px-2.5 py-2 border-b border-l-[3px] border-slate-200 text-sm transition-colors ${
                  active === f.findingId
                    ? 'border-l-slate-900 bg-slate-50 text-slate-900 font-semibold'
                    : 'border-l-transparent hover:bg-slate-50/60 text-slate-600'
                }`}
              >
                <div className="flex items-center gap-1.5">
                  <span className="bp-fig w-6 shrink-0 tabular-nums">
                    {String(i + 1).padStart(2, '0')}
                  </span>
                  <TierBadge tier={f.tier} />
                </div>
                <div className="mt-1 pl-[30px] font-mono text-[11px] truncate">
                  {f.techniqueId}
                </div>
              </button>
            </li>
          ))}
        </ul>
        {items.length === 0 && (
          <p className="text-slate-400 text-sm p-3 border border-dashed border-slate-200 rounded-sm">
            근거 없음
          </p>
        )}
      </div>

      <div>
        {evidence.data && (
          <div className="bp-sheet p-5 space-y-5 animate-draw-in">
            <div className="pb-3 border-b border-slate-200">
              <div className="flex items-center gap-1.5 flex-wrap mb-2">
                <TierBadge tier={evidence.data.tier} />
                <SeverityBadge level={evidence.data.severity} />
                <VerificationBadge
                  tier={evidence.data.tier}
                  steps={evidence.data.decisionTrace}
                />
              </div>
              <span className="text-[15px] font-bold text-slate-900 leading-snug">
                {evidence.data.title}
              </span>
            </div>

            <Section label={`표준 근거 · 인용 ${sources.length}건`}>
              {sources.length ? (
                <>
                  {srcTypes.length > 1 && (
                    <div className="flex flex-wrap gap-1.5 mb-2.5">
                      <FilterChip
                        active={srcFilter === null}
                        onClick={() => setSrcFilter(null)}
                        label={`전체 ${sources.length}`}
                      />
                      {srcTypes.map((t) => (
                        <FilterChip
                          key={t}
                          active={srcFilter === t}
                          onClick={() => setSrcFilter(t)}
                          label={`${t} ${sources.filter((s) => s.type === t).length}`}
                        />
                      ))}
                    </div>
                  )}
                  <ul className="space-y-2.5">
                    {shownSources.map((s, i) => (
                      <li key={i} className="text-sm border-l border-slate-200 pl-3">
                        <div className="flex items-center gap-1.5">
                          <CitationBadge type={s.type} />
                          <span className="font-medium text-slate-800 font-mono text-xs">
                            {s.ref}
                          </span>
                          {typeof s.relevance === 'number' && (
                            <span className="ml-auto bp-fig tabular-nums">
                              관련도 {Math.round(s.relevance * 100)}%
                            </span>
                          )}
                        </div>
                        {s.excerpt && (
                          <p className="text-slate-500 text-xs mt-1 leading-relaxed">
                            {s.excerpt}
                          </p>
                        )}
                      </li>
                    ))}
                  </ul>
                </>
              ) : (
                <p className="text-sm text-slate-400">표준 근거 미등록</p>
              )}
            </Section>

            <Section label="한국어 설명 (XAI)">
              <p className="text-sm text-slate-700 leading-relaxed">
                {evidence.data.explanationKo ?? '설명 일시 불가'}
              </p>
            </Section>

            <Section label="증명 체인 · decisionTrace">
              <DecisionTrace steps={evidence.data.decisionTrace} />
            </Section>

            <Section label="권장 조치 (읽기전용)">
              <p className="text-sm text-slate-700 leading-relaxed">
                {evidence.data.remediation.mitigation ?? '권장 조치 없음'}
              </p>
            </Section>

            <Section label="티어 근거 · provenance">
              <p className="text-xs text-slate-600">
                {evidence.data.tier === 'CONFIRMED'
                  ? '전 검증 단계 통과 · 미해결 없음'
                  : `POTENTIAL: ${evidence.data.reasonPotential || '미결 요소 존재'}`}
              </p>
              <p className="bp-fig mt-1.5">KB {evidence.data.kbVersion}</p>
            </Section>
          </div>
        )}
      </div>
    </div>
  );
}

function Section({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="flex items-center gap-2.5 mb-2">
        <span className="bp-label whitespace-nowrap">{label}</span>
        <span className="h-px flex-1 bg-slate-100" aria-hidden />
      </div>
      {children}
    </div>
  );
}

function FilterChip({
  active,
  onClick,
  label,
}: {
  active: boolean;
  onClick: () => void;
  label: string;
}) {
  return (
    <button
      onClick={onClick}
      className={`font-mono text-[11px] px-2 py-0.5 border rounded-sm transition-colors ${
        active
          ? 'bg-slate-900 text-white border-slate-900'
          : 'bg-white text-slate-500 border-slate-200 hover:border-slate-400'
      }`}
    >
      {label}
    </button>
  );
}
