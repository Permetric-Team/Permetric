import { NativeIcon } from '../../../shared/ui/native-icon';
import { useEffect } from 'react';
import type { IsmsPControlResult, IsmsPFinding } from '../api/types';
import {
  COVERAGE_HINT,
  EVIDENCE_GAP_NOTICE,
  EXPLANATION_EMPTY,
  EXPLANATION_SOURCE_LABEL,
  INPUT_STATE_LABEL,
  classifyEvidenceGap,
  reportStatusLabel,
} from '../ismsp-model';
import {
  CoverageBadge,
  FindingRoleBadge,
  RiskSignal,
  SeverityTag,
  StatusBadge,
} from './ismsp-badges';

interface Props {
  control: IsmsPControlResult | null;
  onClose: () => void;
}

/** 항목 상세 — 우측 Drawer. 판정 이유·근거·증적을 위에서 아래로 순서대로 노출. */
export function IsmsPControlDrawer({ control, onClose }: Props) {
  useEffect(() => {
    if (!control) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [control, onClose]);

  if (!control) return null;
  const c = control;
  const gap = classifyEvidenceGap(c);

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-slate-950/35" onClick={onClose}>
      <div
        role="dialog"
        aria-label={`${c.controlId} ${c.controlNameKo} 상세`}
        className="pm-report-drawer bg-white w-full max-w-2xl h-full border-l border-slate-900 flex flex-col"
        aria-modal="true"
        onClick={(e) => e.stopPropagation()}
      >
        {/* 헤더 */}
        <div className="flex items-start justify-between px-5 py-4 border-b border-slate-200 shrink-0">
          <div className="pr-4">
            <div className="font-mono text-xs text-slate-400 tracking-wider">{c.controlId}</div>
            <h3 className="text-[15px] font-bold text-slate-900 mt-0.5">{c.controlNameKo}</h3>
            <div className="flex items-center gap-1.5 mt-2 flex-wrap">
              <StatusBadge status={c.status} label={reportStatusLabel(c)} />
              <CoverageBadge level={c.coverageLevel} />
              <RiskSignal detected={c.relatedRiskDetected} status={c.status} />
            </div>
          </div>
          <button
            onClick={onClose}
            className="font-mono text-slate-400 hover:text-slate-900 text-lg leading-none shrink-0"
            aria-label="닫기"
          >
            <NativeIcon name="close" />
          </button>
        </div>

        <div className="overflow-y-auto px-5 py-5 text-sm">
          {/* 증적 부족 사유 안내 — NONE(대상 아님)과 수동 확인 필요를 구분 */}
          {gap && (
            <div className="border border-slate-200 bg-slate-50 px-3.5 py-3 mb-5 rounded-sm">
              <div className="flex items-center gap-1.5">
                <NativeIcon name="info" className="text-slate-500 shrink-0" />
                <span className="text-xs font-semibold text-slate-700">
                  {EVIDENCE_GAP_NOTICE[gap].title}
                </span>
              </div>
              <p className="text-xs text-slate-500 leading-relaxed mt-1.5">
                {EVIDENCE_GAP_NOTICE[gap].body}
              </p>
            </div>
          )}

          {/* 요약(RAG) — 가장 먼저 읽는 곳. 연보라 박스로 은은하게 강조 */}
          <div className="border-l-[3px] border-l-indigo-600 border border-slate-200 bg-indigo-50/40 px-4 py-3.5 mb-5 rounded-sm">
            <div className="flex items-center gap-1.5 mb-2">
              <NativeIcon name="message" className="text-indigo-700" />
              <span className="bp-label text-indigo-700">요약</span>
              {c.explanationSource && (
                <span className="ml-auto bp-fig border border-slate-200 px-1.5 py-px">
                  {EXPLANATION_SOURCE_LABEL[c.explanationSource]}
                </span>
              )}
            </div>
            {c.explanationKo ? (
              <p className="text-sm text-slate-800 leading-[1.75] whitespace-pre-line">
                {c.explanationKo}
              </p>
            ) : (
              <p className="text-xs text-slate-500 leading-relaxed">{EXPLANATION_EMPTY}</p>
            )}
          </div>

          {/* ── 왜 이 판정인지 (요약 → 근거 → Finding 한 흐름) ── */}

          {/* 판정 이유 */}
          <Section title="판정 이유" hint="엔진 룰 기반 · 결정론">
            <p className="text-sm text-slate-700 leading-relaxed">{c.judgmentReasonKo}</p>
          </Section>

          {/* 판정 결과 상세 — 자동 분석 범위·입력·detector */}
          <Section title="판정 결과">
            <div className="border border-slate-200 bg-slate-50 px-3.5 py-3 space-y-2 rounded-sm">
              <Row label="자동 분석 범위">{COVERAGE_HINT[c.coverageLevel]}</Row>
              <Row label="입력 가용성">
                {INPUT_STATE_LABEL[c.inputAssessment.state]}
                {c.inputAssessment.missingInputs.length > 0 && (
                  <span className="text-amber-700">
                    {' '}
                    — 부족: {c.inputAssessment.missingInputs.join(', ')}
                  </span>
                )}
              </Row>
              {c.autoScope && (
                <>
                  <Row label="자동 점검 관점">{c.autoScope.checkedKo}</Row>
                  <Row label="자동 점검 결과">{c.autoScope.resultKo}</Row>
                  {c.autoScope.detectorsUsed.length > 0 && (
                    <Row label="사용 detector">
                      <span className="flex flex-wrap gap-1">
                        {c.autoScope.detectorsUsed.map((d) => (
                          <code
                            key={d}
                            className="text-[11px] font-mono bg-white border border-slate-200 text-slate-600 px-1.5 py-0.5 rounded-xs"
                          >
                            {d}
                          </code>
                        ))}
                      </span>
                    </Row>
                  )}
                </>
              )}
            </div>
          </Section>

          {/* 분석 근거 — decisionTrace (Finding 있을 때만) */}
          {c.findings.length > 0 && (
            <Section title="분석 근거">
              <div className="space-y-3">
                {c.findings.map((f) => (
                  <TraceBlock key={f.id} finding={f} />
                ))}
              </div>
            </Section>
          )}

          {/* 연결된 Finding (있을 때만) */}
          {c.findings.length > 0 && (
            <Section title="연결된 Finding" count={c.findings.length}>
              <div className="space-y-2">
                {c.findings.map((f) => (
                  <FindingCard key={f.id} finding={f} />
                ))}
              </div>
            </Section>
          )}

          {/* ── 그래서 무엇을 (조치 → 확인 → 증적) ── */}

          {/* 개선 권고 — 자동 판정 대상이 아닌 항목에는 표시하지 않음 */}
          {gap !== 'NOT_APPLICABLE' && (
            <Section title="개선 권고">
              {c.remediationKo && c.status !== 'SATISFIED' ? (
                <p className="text-sm text-slate-700 leading-relaxed">
                  {c.remediationKo}
                </p>
              ) : (
                <Empty>
                  {c.status === 'SATISFIED'
                    ? '기준을 충족하여 별도 개선 권고가 없습니다.'
                    : '개선 권고가 제공되지 않는 항목입니다.'}
                </Empty>
              )}
              <p className="text-[11px] text-slate-400 mt-2">
                ※ 코드는 자동 수정하지 않습니다 — 권고를 참고해 직접 반영하세요.
              </p>
            </Section>
          )}

          {/* 담당자 확인 항목 — 비어 있으면 섹션 자체를 숨김 */}
          <Section
            title="담당자 확인 항목"
            count={c.manualCheckpoints.length}
            hint="KISA 인증기준 안내서"
            hideWhenEmpty
          >
            <ul className="space-y-2.5">
              {c.manualCheckpoints.map((m, i) => (
                <li key={i} className="flex gap-2.5 text-sm text-slate-700 leading-[1.65]">
                  <span className="text-slate-300 shrink-0 mt-px">·</span>
                  <span>{m}</span>
                </li>
              ))}
            </ul>
          </Section>

          {/* 증적 — 칩(pill)으로. 비어 있으면 섹션 자체를 숨김 */}
          <Section
            title="증적"
            count={c.requiredEvidence.length}
            hint="KISA 인증기준 안내서"
            hideWhenEmpty
          >
            <div className="flex flex-wrap gap-1.5">
              {c.requiredEvidence.map((e, i) => (
                <span
                  key={i}
                  className="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded-sm px-2.5 py-1"
                >
                  {e}
                </span>
              ))}
            </div>
          </Section>

          {/* 근거 법령 — 맨 아래, 참조 영역 */}
          {c.relatedRegulations && c.relatedRegulations.length > 0 && (
            <div className="mt-6 -mx-5 -mb-5 px-5 py-4 border-t border-slate-200 bg-slate-50">
              <h4 className="bp-label mb-2">근거 법령</h4>
              <ul className="space-y-1">
                {c.relatedRegulations.map((r, i) => (
                  <li key={i} className="text-xs text-slate-500 leading-relaxed">
                    · {r}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

/* ── 하위 블록 ─────────────────────────────────────────── */

function TraceBlock({ finding }: { finding: IsmsPFinding }) {
  const steps = finding.decisionTrace ?? [];
  return (
    <div className="border border-slate-200 px-3 py-2.5 rounded-sm">
      <div className="flex items-center gap-1.5 mb-2">
        <FindingRoleBadge role={finding.role} />
        <code className="text-[11px] font-mono text-slate-500">{finding.rule}</code>
      </div>
      {steps.length === 0 ? (
        <p className="text-xs text-slate-400">
          판정 단계가 기록되지 않은 참고 신호입니다.
        </p>
      ) : (
        <ul className="space-y-1.5">
          {steps.map((t, i) => (
            <li key={i} className="flex gap-2 text-sm">
              <span
                aria-hidden
                className={`shrink-0 mt-0.5 flex h-3.5 w-3.5 items-center justify-center border text-[9px] font-bold leading-none ${
                  t.passed
                    ? 'border-emerald-600 bg-emerald-50 text-emerald-700'
                    : 'border-dashed border-amber-500 bg-amber-50 text-amber-700'
                }`}
              >
                {t.passed ? '✓' : '!'}
              </span>
              <span>
                <span className="text-slate-800">{t.check}</span>
                {t.detail && <span className="text-slate-400 text-xs ml-1">— {t.detail}</span>}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function FindingCard({ finding: f }: { finding: IsmsPFinding }) {
  return (
    <div className="border border-slate-200 px-3 py-2.5 rounded-sm">
      <div className="flex items-center gap-1.5 mb-1.5 flex-wrap">
        <FindingRoleBadge role={f.role} />
        <SeverityTag level={f.severity} />
        <span className="bp-fig">{f.tier}</span>
        <code className="ml-auto text-[11px] font-mono text-slate-300">{f.id}</code>
      </div>
      <div className="text-sm font-medium text-slate-800">{f.titleKo}</div>
      <div className="text-xs text-slate-400 mt-0.5 font-mono">{f.principal}</div>

      <div className="mt-2 grid grid-cols-2 gap-2">
        <MiniList label="Actions" items={f.actions} />
        <MiniList label="Resources" items={f.resources} />
      </div>

      <div className="mt-2.5 pt-2.5 border-t border-slate-100 text-[11px] text-slate-500">
        <span className="text-slate-400">표준 근거 </span>
        {f.evidence.standard}
        {f.evidence.technique && (
          <span className="text-slate-400"> · {f.evidence.technique}</span>
        )}
        <span className="text-slate-300"> ({f.evidence.sourceType})</span>
      </div>
    </div>
  );
}

function MiniList({ label, items }: { label: string; items: string[] }) {
  return (
    <div>
      <div className="bp-fig mb-1">{label}</div>
      <div className="flex flex-wrap gap-1">
        {items.length === 0 ? (
          <span className="text-[11px] text-slate-300">—</span>
        ) : (
          items.map((it) => (
            <code
              key={it}
              className="text-[11px] font-mono bg-slate-100 border border-slate-200 text-slate-600 px-1.5 py-0.5 rounded-xs"
            >
              {it}
            </code>
          ))
        )}
      </div>
    </div>
  );
}

function Section({
  title,
  count,
  hint,
  hideWhenEmpty,
  children,
}: {
  title: string;
  count?: number;
  hint?: string;
  /**
   * count가 0이면 섹션 자체를 렌더링하지 않는다.
   *
   * 자동 판정 대상이 아닌 항목(coverageLevel=NONE, 101개 중 87개)은
   * manualCheckpoints·requiredEvidence가 비어 있는 것이 정상 상태다.
   * 이때 "없습니다"를 노출하면 미완성처럼 보이므로 섹션을 감춘다.
   * (항목이 채워지면 조건이 자동으로 풀려 다시 표시된다.)
   */
  hideWhenEmpty?: boolean;
  children: React.ReactNode;
}) {
  if (hideWhenEmpty && !count) return null;
  return (
    <div className="mb-5">
      <div className="flex items-baseline gap-2 mb-2.5 border-b border-slate-100 pb-1.5">
        <h4 className="text-[13px] font-bold text-slate-900">{title}</h4>
        {count !== undefined && (
          <span className="font-mono text-[11px] text-slate-600 bg-slate-100 border border-slate-200 px-1.5 min-w-[20px] text-center tabular-nums">
            {count}
          </span>
        )}
        {hint && <span className="bp-fig ml-auto">{hint}</span>}
      </div>
      {children}
    </div>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex gap-2.5 text-xs">
      <span className="bp-fig shrink-0 w-24 pt-px">{label}</span>
      <span className="text-slate-700 flex-1 leading-relaxed">{children}</span>
    </div>
  );
}

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="text-xs text-slate-400">{children}</p>;
}
