import { useEffect, useRef, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import { apiClient } from '../shared/api/client';
import { ConfirmModal } from '../shared/ui/confirm-modal';

const STAGES_STATIC = [
  { key: 'FETCHING', label: '레포지토리 수집' },
  { key: 'PARSING', label: 'IaC 해석' },
  { key: 'GRAPH_BUILD', label: '권한 그래프 구축' },
  { key: 'DETECTION', label: '위험 경로 판정' },
  { key: 'EVIDENCE', label: '근거·설명 생성' },
];
// RUNTIME_ENHANCED: PARSING 다음에 CloudTrail 로그 주입 단계(3-4)
const STAGES_RUNTIME = [
  { key: 'FETCHING', label: '레포지토리 수집' },
  { key: 'PARSING', label: 'IaC 해석' },
  { key: 'LOG_INGEST', label: 'CloudTrail 로그 주입' },
  { key: 'GRAPH_BUILD', label: '권한 그래프 구축' },
  { key: 'DETECTION', label: '위험 경로 판정' },
  { key: 'EVIDENCE', label: '근거·설명 생성' },
];

interface DoneData {
  analysisId: string;
  findingsCount: number;
  summary: { confirmedCount?: number; potentialCount?: number; privEscPathCount?: number };
}
interface ErrData {
  code: string;
  detail: string;
  failedReason?: string;
}

export function AnalyzingPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  // 시작 단계를 'FETCHING' 으로 박아두면, 이미 끝난 분석을 열어도 첫 단계가
  // 깜빡이며 "지금 수집 중" 처럼 보인다. 서버가 알려주기 전까지는 아무 단계도
  // 진행 중이 아니다 — 빈 문자열이 그 사실을 그대로 나타낸다.
  const [stage, setStage] = useState('');
  const [progress, setProgress] = useState(0);
  // 완료 여부를 확인하는 동안은 진행바를 그리지 않는다. 0% 바가 돌면
  // 사용자는 "다시 분석하는구나" 로 읽는다.
  const [checking, setChecking] = useState(true);
  const [logs, setLogs] = useState<string[]>([]);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [done, setDone] = useState<DoneData | null>(null);
  const [error, setError] = useState<ErrData | null>(null);
  const [canceled, setCanceled] = useState(false);
  const [showCancel, setShowCancel] = useState(false);
  const [canceling, setCanceling] = useState(false);
  const [mode, setMode] = useState<string>('STATIC');
  const finished = useRef(false);

  const STAGES = mode === 'RUNTIME_ENHANCED' ? STAGES_RUNTIME : STAGES_STATIC;
  const ORDER = STAGES.map((s) => s.key).concat('COMPLETED');

  const doCancel = async () => {
    setShowCancel(false);
    setCanceling(true);
    try {
      await apiClient(`/v1/analyses/${id}`, { method: 'DELETE' });
      finished.current = true;
      setCanceled(true);
    } catch {
      /* SSE의 CANCELED 이벤트가 상태를 갱신 */
    } finally {
      setCanceling(false);
    }
  };

  // 마운트 시 이미 끝난 분석인지 먼저 묻는다(새로고침·목록에서 재진입).
  useEffect(() => {
    if (!id || finished.current) return;
    let alive = true;
    apiClient<{ status: string; mode?: string; summary: Record<string, unknown> }>(
      `/v1/analyses/${id}`,
    ).then((d) => {
      if (!alive) return;
      if (d.mode) setMode(d.mode);
      if (d.status === 'COMPLETED') {
        finished.current = true;
        setStage('COMPLETED');
        setProgress(1);
        setDone({
          analysisId: id,
          findingsCount: 0,
          summary: d.summary as DoneData['summary'],
        });
      } else if (d.status === 'FAILED') {
        finished.current = true;
        setError({ code: 'ANALYSIS_FAILED', detail: '분석이 실패했습니다.' });
      }
    }).catch(() => { /* 스트림이 처리한다 */ })
      .finally(() => { if (alive) setChecking(false); });
    return () => { alive = false; };
  }, [id]);

  // **확인이 끝난 뒤에만** 스트림을 연다.
  //
  // 예전에는 두 effect 가 같은 마운트에서 잇달아 돌았는데, 위 확인은
  // 비동기라 여기 올 때 `finished.current` 는 아직 false 였다. 그래서 이미
  // 끝난 분석에도 진행 스트림을 열어놓고 서버가 무언가 보내주길 기다렸고,
  // 그동안 화면은 "분석하고 있습니다" + 0% 진행바를 보여줬다.
  useEffect(() => {
    if (!id || checking || finished.current) return;
    const es = new EventSource(`/v1/analyses/${id}/stream`, {
      withCredentials: true,
    });
    es.addEventListener('stage', (e) => {
      const d = JSON.parse((e as MessageEvent).data);
      setStage(d.stage);
      setProgress(d.progress);
    });
    es.addEventListener('log', (e) => {
      const d = JSON.parse((e as MessageEvent).data);
      setLogs((l) => [...l, d.message]);
    });
    es.addEventListener('warning', (e) => {
      const d = JSON.parse((e as MessageEvent).data);
      setWarnings((w) => [...w, d.message]);
    });
    es.addEventListener('done', (e) => {
      finished.current = true;
      setDone(JSON.parse((e as MessageEvent).data));
      // 레포 목록의 "분석함/미분석" 배지가 방금 바뀌었다.
      queryClient.invalidateQueries({ queryKey: ['repositories'] });
      es.close();
    });
    es.addEventListener('error', (e) => {
      const data = (e as MessageEvent).data;
      if (data) {
        finished.current = true;
        try {
          const parsed = JSON.parse(data);
          if (parsed.code === 'CANCELED') setCanceled(true);
          else setError(parsed);
        } catch {
          setError({ code: 'ANALYSIS_FAILED', detail: '분석 중 오류가 발생했습니다.' });
        }
        es.close();
      }
      // no data = transient connection error; EventSource auto-reconnects
    });
    return () => es.close();
  }, [id, checking, queryClient]);

  const currentIdx = ORDER.indexOf(stage);

  // 머리말은 **실제 상태**를 말해야 한다. 예전에는 완료된 분석을 열어도
  // "분석하고 있습니다" 가 그대로 떠서, 다시 분석이 도는 것처럼 보였다.
  const headline = error
    ? '분석 실패'
    : canceled
      ? '분석 취소됨'
      : done
        ? '분석 완료'
        : checking
          ? '분석 결과 여는 중'
          : '분석 진행';

  const subline = error
    ? '아래 사유를 확인한 뒤 다시 시도할 수 있습니다.'
    : canceled
      ? '진행 중이던 분석을 중단했습니다.'
      : done
        ? '이미 끝난 분석입니다. 결과를 바로 열 수 있습니다.'
        : checking
          ? '이 분석이 이미 끝났는지 확인하고 있습니다.'
          : '선택한 레포지토리의 IAM 권한 위험을 분석하고 있습니다.';

  return (
    <div className="pm-page pm-analysis-progress max-w-2xl mx-auto p-5 sm:p-8">
      <header className="pm-page-heading mb-6">
        <h1 className="mt-1.5 text-xl font-extrabold text-slate-900">{headline}</h1>
        <p className="text-slate-600 text-sm mt-1.5">{subline}</p>
      </header>

      {!error && !canceled && !checking && (
        <div className="pm-progress-card bp-sheet p-4 sm:p-5 mb-4">
          {/* 진행 눈금 — 도면의 스케일 바 */}
          <div className="flex items-center justify-between mb-1.5">
            <span className="bp-label">분석 단계</span>
            <span className="font-mono text-[11px] font-bold text-slate-700 tabular-nums">
              {Math.round(progress * 100)}%
            </span>
          </div>
          <div className="pm-progress-track relative w-full h-2.5 bg-slate-100 border border-slate-200 overflow-hidden" role="progressbar" aria-label="분석 진행률" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(progress * 100)}>
            <div
              className="h-full bg-indigo-500 transition-all duration-500"
              style={{ width: `${Math.round(progress * 100)}%` }}
            />
          </div>

          <ol className="mt-5 relative border-l border-slate-200 ml-2.5">
            {STAGES.map((s, i) => {
              const state =
                done || currentIdx > i ? 'done' : currentIdx === i ? 'active' : 'todo';
              return (
                <li key={s.key} className={`pm-progress-stage is-${state} relative pl-5 pb-3.5 last:pb-0`} aria-current={state === 'active' ? 'step' : undefined}>
                  <span
                    className={`absolute -left-[11px] top-0 w-[21px] h-[21px] flex items-center justify-center font-mono text-[10px] font-bold border ${
                      state === 'done'
                        ? 'bg-emerald-600 border-emerald-600 text-white'
                        : state === 'active'
                          ? 'bg-slate-900 border-slate-900 text-white'
                          : 'bg-white border-slate-200 text-slate-400'
                    }`}
                  >
                    {state === 'done' ? <svg aria-hidden="true" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="m5 12 4 4L19 6" strokeLinecap="round" strokeLinejoin="round" /></svg> : i + 1}
                  </span>
                  <span
                    className={`text-sm leading-[21px] ${
                      state === 'todo'
                        ? 'text-slate-400'
                        : state === 'active'
                          ? 'text-slate-900 font-bold'
                          : 'text-slate-700'
                    }`}
                  >
                    {s.label}
                  </span>
                </li>
              );
            })}
          </ol>

          {!done && (
            <button
              onClick={() => setShowCancel(true)}
              disabled={canceling}
              className="mt-5 bp-fig hover:text-red-600 underline disabled:opacity-50 transition-colors"
            >
              {canceling ? '취소 중…' : '분석 취소'}
            </button>
          )}
        </div>
      )}

      {warnings.map((w, i) => (
        <div
          key={i}
          className="mb-2 px-3 py-2 text-xs bg-amber-50 border border-amber-300 text-amber-900 rounded-sm"
        >
          {w}
        </div>
      ))}

      {logs.length > 0 && !error && (
        <div className="mb-4 bp-code p-3 text-[11px] font-mono max-h-32 overflow-auto">
          {logs.map((l, i) => (
            <div key={i} className="leading-relaxed">
              <span className="text-slate-500 select-none">
                {String(i + 1).padStart(3, '0')}
              </span>{' '}
              {l}
            </div>
          ))}
        </div>
      )}

      {done && (
        <div className="pm-complete-card bp-sheet p-4">
          <p className="pm-complete-title text-slate-900 text-sm"><span aria-hidden="true" className="pm-complete-icon"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5"><path d="m5 12 4 4L19 6" strokeLinecap="round" strokeLinejoin="round" /></svg></span>분석 완료</p>
          <p className="mt-2 text-xs text-slate-500 break-all">분석 ID: {done.analysisId}</p>
          <dl className="mt-3 grid grid-cols-3 gap-3 border-t border-emerald-200 pt-3">
            <div>
              <dt className="bp-fig">확정 위험</dt>
              <dd className="font-mono text-lg font-bold text-slate-900 tabular-nums">
                {done.summary.confirmedCount ?? 0}
              </dd>
            </div>
            <div>
              <dt className="bp-fig">검토 필요</dt>
              <dd className="font-mono text-lg font-bold text-slate-900 tabular-nums">
                {done.summary.potentialCount ?? 0}
              </dd>
            </div>
            <div>
              <dt className="bp-fig">권한상승 경로</dt>
              <dd className="font-mono text-lg font-bold text-slate-900 tabular-nums">
                {done.summary.privEscPathCount ?? 0}
              </dd>
            </div>
          </dl>
          <p className="text-xs text-slate-600 mt-3 leading-relaxed">
            결과 화면에서 위협 상세·분석 근거·최소권한 그래프·수집 매니페스트를 확인할 수 있습니다.
          </p>
          <div className="mt-3.5 flex flex-wrap gap-3 items-center">
            <button
              onClick={() => navigate(`/analysis/${id}/threats`)}
              className="bp-btn bp-btn-primary px-4 py-2 text-sm"
            >
              결과 보기 <span aria-hidden="true">→</span>
            </button>
            <button
              onClick={() => navigate('/repos')}
              className="bp-fig underline hover:text-slate-800"
            >
              레포 선택으로
            </button>
          </div>
        </div>
      )}

      {canceled && (
        <div className="bp-sheet bp-hatch p-4">
          <div className="bg-white border border-slate-200 p-4 rounded-sm">
            <p className="text-slate-800 font-bold text-sm">분석이 취소되었습니다</p>
            <p className="text-slate-500 text-xs mt-1.5">
              진행 중이던 분석을 중단했습니다. 다시 레포를 선택해 분석할 수 있습니다.
            </p>
            <button
              onClick={() => navigate('/repos')}
              className="mt-3 bp-btn bp-btn-primary px-4 py-2 text-sm"
            >
              레포 선택으로
            </button>
          </div>
        </div>
      )}

      {error && (
        <div className="border border-red-300 bg-red-50 p-4 rounded-sm bp-crop">
          <p className="text-red-800 font-bold text-sm">분석 실패</p>
          <p className="text-red-700 text-xs mt-1.5 font-mono leading-relaxed">
            {error.failedReason ? `[${error.failedReason}] ` : ''}
            {error.detail}
          </p>
          <div className="mt-3 flex gap-4">
            <button
              onClick={() => navigate('/repos')}
              className="bp-fig text-red-700 underline hover:text-red-800"
            >
              재시도
            </button>
            <button
              onClick={() => navigate('/repos')}
              className="bp-fig underline hover:text-slate-800"
            >
              레포 선택으로
            </button>
          </div>
        </div>
      )}

      <ConfirmModal
        open={showCancel}
        title="분석 취소"
        message="진행 중인 분석을 중단합니다. 지금까지의 진행 상황은 저장되지 않습니다."
        confirmLabel="분석 취소"
        cancelLabel="계속 진행"
        danger
        onConfirm={doCancel}
        onCancel={() => setShowCancel(false)}
      />
    </div>
  );
}
