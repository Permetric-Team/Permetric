import { useEffect, useState } from 'react';
import { useParams, useSearchParams } from 'react-router-dom';
import {
  useFindings,
  useEvidence,
  useTriageMutation,
  type TriageStatus,
} from '../shared/hooks/use-analysis-results';
import {
  TierBadge,
  SeverityBadge,
  DecisionTrace,
  IndependentVerifyBadge,
  ChokepointBadge,
  sortFindings,
} from '../shared/ui/result-ui';

const TRIAGE: Record<string, [string, string]> = {
  none: ['미처리', 'bg-slate-100 text-slate-500 border-slate-200'],
  reviewed: ['검토됨', 'bg-emerald-100 text-emerald-800 border-emerald-300'],
  snoozed: ['보류', 'bg-amber-100 text-amber-800 border-amber-300'],
  dismissed: ['무시', 'bg-slate-200 text-slate-500 border-slate-300'],
};
const TRIAGE_ACTIONS: TriageStatus[] = ['reviewed', 'snoozed', 'dismissed'];

/** 도면 소절 제목 — 라벨 + 오른쪽으로 뻗는 괘선. */
function Rule({ children, right }: { children: React.ReactNode; right?: React.ReactNode }) {
  return (
    <div className="flex items-center gap-2.5 mb-3">
      <span className="bp-label whitespace-nowrap">{children}</span>
      <span className="h-px flex-1 bg-slate-200" aria-hidden />
      {right}
    </div>
  );
}

export function ThreatsPage() {
  const { id } = useParams<{ id: string }>();
  const [searchParams] = useSearchParams();
  const highlightId = searchParams.get('highlight');
  const [sel, setSel] = useState<string | null>(highlightId);
  const { data, isLoading } = useFindings(id!);
  const evidence = useEvidence(id!, sel);
  const triageMut = useTriageMutation(id!);
  const items = sortFindings(data?.items ?? []);
  const selTriage = items.find((f) => f.findingId === sel)?.triage ?? 'none';

  useEffect(() => {
    if (!sel && !highlightId && items.length > 0) setSel(items[0].findingId);
  }, [sel, highlightId, items]);

  useEffect(() => {
    if (!highlightId) return;

    const exists = items.some((finding) => finding.findingId === highlightId);
    if (!exists) return;

    setSel(highlightId);

    const timer = window.setTimeout(() => {
      document.getElementById(`finding-${highlightId}`)?.scrollIntoView({
        behavior: 'smooth',
        block: 'center',
      });
    }, 100);

    return () => window.clearTimeout(timer);
  }, [highlightId, items]);

  return (
    <div className="pm-threat-workspace">
      <section className="pm-threat-list" aria-label="탐지된 위협">
        <Rule
          right={
            <span className="bp-fig tabular-nums">{items.length}건</span>
          }
        >
          탐지된 위협
        </Rule>

        {isLoading && (
          <ul className="space-y-2">
            {[0, 1, 2].map((i) => (
              <li key={i} className="bp-skeleton h-[78px]" />
            ))}
          </ul>
        )}
        {!isLoading && items.length === 0 && (
          <div className="border border-emerald-300 bg-emerald-50 p-8 text-center rounded-sm">
            <p className="text-emerald-800 font-bold text-sm">탐지된 위협 없음</p>
            <p className="text-slate-500 text-xs mt-1.5">이 레포는 확정 위험이 없습니다.</p>
          </div>
        )}
        <ul className="pm-findings">
          {items.map((f, i) => {
            const active = sel === f.findingId;
            return (
              <li key={f.findingId} id={`finding-${f.findingId}`}>
                <button
                  onClick={() => setSel(f.findingId)}
                  aria-pressed={active}
                  className={`pm-finding${active ? ' is-active' : ''}`}
                >
                  <div className="flex items-center gap-1.5 mb-1.5 flex-wrap">
                    <span className="pm-finding-number bp-fig tabular-nums">
                      {String(i + 1).padStart(2, '0')}
                    </span>
                    <TierBadge tier={f.tier} />
                    <SeverityBadge level={f.riskLevel} />
                    <span className="pm-finding-rule bp-fig">{f.riskType}</span>
                    {f.triage !== 'none' && (
                      <span
                        className={`ml-auto bp-tag border ${
                          (TRIAGE[f.triage] ?? TRIAGE.none)[1]
                        }`}
                      >
                        {(TRIAGE[f.triage] ?? TRIAGE.none)[0]}
                      </span>
                    )}
                  </div>
                  <div className="pm-finding-title">
                    {f.summary}
                  </div>
                  <div className="pm-finding-meta">
                    <span>
                      {f.file}
                      {f.lineNo ? `:${f.lineNo}` : ''}
                    </span>
                    <span className="text-slate-300">·</span>
                    <span>{f.principal.split('.').pop()}</span>
                  </div>
                </button>
              </li>
            );
          })}
        </ul>
      </section>

      <section className="pm-threat-detail" aria-label="판정 근거와 권장 조치">
        <Rule>판정 근거와 권장 조치</Rule>

        {!sel && (
          <div className="pm-detail-empty bp-sheet p-8 text-center">
            <p className="text-slate-500 text-sm bg-white inline-block px-4 py-2 border border-slate-200 rounded-sm">
              왼쪽에서 위협을 선택하면 판정 근거와 권장 조치가 표시됩니다.
            </p>
          </div>
        )}
        {sel && evidence.isLoading && (
          <div className="bp-sheet p-6 text-sm text-slate-500" role="status">판정 근거를 불러오는 중입니다</div>
        )}
        {sel && evidence.isError && (
          <div className="bp-sheet p-6 text-sm text-slate-600" role="alert">
            <p>판정 근거를 불러오지 못했습니다</p>
            <button type="button" className="bp-btn bp-btn-outline px-3 py-2 mt-3" onClick={() => evidence.refetch()}>다시 시도</button>
          </div>
        )}
        {sel && evidence.data && (
          <div className="pm-evidence-card bp-sheet p-4 space-y-5">
            <div className="pb-3 border-b border-slate-200">
              <div className="flex items-center gap-1.5 mb-2 flex-wrap">
                <TierBadge tier={evidence.data.tier} />
                <SeverityBadge level={evidence.data.severity} />
                {evidence.data.chokepoint && <ChokepointBadge />}
              </div>
              <h2 className="pm-evidence-title">{evidence.data.title}</h2>
              <div className="font-mono text-[11px] text-slate-400 mt-1">
                {evidence.data.principal}
              </div>
              <div className="pm-verification-row">
                <span className="bp-label">독립 검증</span>
                {evidence.data.verification
                  ? <IndependentVerifyBadge verification={evidence.data.verification} />
                  : <span className="bp-fig">검증 정보 없음</span>}
              </div>
            </div>

            <div>
              <div className="bp-label mb-2">
                트리아지 <span className="normal-case tracking-normal">— 개인 상태만, 판정 불변</span>
              </div>
              <div className="pm-triage-controls">
                {TRIAGE_ACTIONS.map((t) => {
                  const active = selTriage === t;
                  return (
                    <button
                      key={t}
                      disabled={triageMut.isPending}
                      aria-pressed={active}
                      onClick={() =>
                        sel &&
                        triageMut.mutate({ fid: sel, triage: active ? 'none' : t })
                      }
                      className={`pm-triage-button${active ? ' is-active' : ''}`}
                    >
                      {TRIAGE[t][0]}
                      {active && ' ✓'}
                    </button>
                  );
                })}
              </div>
            </div>

            {evidence.data.sourceFile && (
              <div>
                <div className="bp-label mb-1.5 flex items-center gap-2 flex-wrap">
                  소스 위치
                  <span className="font-mono text-slate-600 normal-case tracking-normal">
                    {evidence.data.sourceFile}
                    {evidence.data.sourceLine ? `:${evidence.data.sourceLine}` : ''}
                  </span>
                </div>
                {evidence.data.sourceSnippet.length > 0 && (
                  <pre className="pm-source-code bp-code p-4 overflow-x-auto leading-relaxed">
                    {evidence.data.sourceSnippet.map((s) => {
                      const hit = s.line === evidence.data!.sourceLine;
                      return (
                        <div
                          key={s.line}
                          className={`flex ${
                            hit ? 'bg-red-500/20 -mx-3 px-3 border-l-2 border-red-400' : ''
                          }`}
                        >
                          <span
                            className={`inline-block w-8 shrink-0 text-right pr-2 select-none ${
                              hit ? 'text-red-300' : 'text-slate-500'
                            }`}
                          >
                            {s.line}
                          </span>
                          <code className={hit ? 'text-red-100' : ''}>{s.text}</code>
                        </div>
                      );
                    })}
                  </pre>
                )}
                <p className="text-[11px] text-slate-400 mt-1.5">
                  선언부만 표시 · 시크릿은 마스킹됩니다.
                </p>
              </div>
            )}

            <div>
              <div className="bp-label mb-3">단계별 판정 근거</div>
              <DecisionTrace steps={evidence.data.decisionTrace} />
              {evidence.data.reasonPotential && (
                <p className="text-xs text-amber-800 mt-2.5 border border-dashed border-amber-400 bg-amber-50 px-2.5 py-1.5 rounded-sm">
                  검토 사유: {evidence.data.reasonPotential}
                </p>
              )}
            </div>

            <div>
              <div className="bp-label mb-2">권장 조치 (읽기전용)</div>
              <div className="flex items-start gap-2">
                <p className="text-sm text-slate-700 flex-1 leading-relaxed">
                  {evidence.data.remediation.mitigation ?? '권장 조치 없음'}
                </p>
                {evidence.data.remediation.mitigation && (
                  <button
                    onClick={() =>
                      navigator.clipboard?.writeText(evidence.data!.remediation.mitigation!)
                    }
                    className="bp-fig underline shrink-0 hover:text-slate-800"
                  >
                    복사
                  </button>
                )}
              </div>
              {evidence.data.remediation.suggestedFix && (
                <div className="mt-3.5">
                  <div className="bp-label mb-1.5 flex items-center justify-between">
                    <span>수정 예시 (Terraform · 읽기전용)</span>
                    <button
                      onClick={() =>
                        navigator.clipboard?.writeText(
                          evidence.data!.remediation.suggestedFix!,
                        )
                      }
                      className="underline normal-case hover:text-slate-800"
                    >
                      복사
                    </button>
                  </div>
                  <pre className="bp-code p-4 overflow-x-auto whitespace-pre leading-relaxed text-emerald-200">
                    <code>{evidence.data.remediation.suggestedFix}</code>
                  </pre>
                </div>
              )}
              <p className="text-[11px] text-slate-400 mt-2.5 border-t border-slate-200 pt-2.5">
                ※ 코드는 자동 수정하지 않습니다 — 예시를 참고해 직접 반영하세요.
              </p>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
