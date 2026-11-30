import { useState } from 'react';
import { NavLink, Outlet, useParams, useNavigate } from 'react-router-dom';
import { ConfirmModal } from '../shared/ui/confirm-modal';
import { ManifestPanel } from '../shared/ui/manifest-panel';
import {
  stalenessUnknownKo,
  useAnalysisDetail,
  useFindings,
  useGraph,
} from '../shared/hooks/use-analysis-results';
import { ChatLauncher } from '../features/chat/chat-launcher';
import { ChatPanel } from '../features/chat/chat-panel';

const TABS = [
  { to: 'threats', label: '위협 상세' },
  { to: 'evidence', label: '분석 근거' },
  { to: 'graph', label: '최소권한 그래프' },
  { to: 'unused', label: '미사용 권한' },
  { to: 'isms-p', label: 'ISMS-P 보고서' },
];

const SEV_ORDER = ['critical', 'high', 'medium', 'low'] as const;
const SEV_KO: Record<string, string> = {
  critical: '치명적',
  high: '높음',
  medium: '보통',
  low: '낮음',
};
export function ResultLayout() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [confirmReselect, setConfirmReselect] = useState(false);
  const [manifestOpen, setManifestOpen] = useState(false);
  const detail = useAnalysisDetail(id!);
  const stale = detail.data?.staleness;

  return (
    <div className="pm-result-page">
      {/*
        확인하지 **못한** 경우. 예전에는 이 상태가 `isStale: false` 로 뭉개져
        아무 표시도 없었다 — 화면이 조용하니 최신인 줄 알게 된다.
        노란색(경고)이 아니라 회색(모름)으로 구분해 둔다.
      */}
      {stale && !stale.checked && stale.reason !== 'NOT_COMPLETED' && (
        <div className="pm-freshness mb-4 flex items-start gap-3 border border-slate-300 bg-slate-100 px-4 py-3 rounded-sm">
          <span className="pm-info-mark" aria-hidden>i</span>
          <div className="flex-1 text-sm">
            <span className="font-bold text-slate-700">최신 여부 확인 불가</span>
            <span className="text-slate-600">
              {' '}— {stalenessUnknownKo(stale.reason)} 아래 결과는 분석 시점{' '}
              <code className="font-mono text-xs bg-white border border-slate-200 px-1 rounded-xs">
                {stale.analyzedCommit.slice(0, 7)}
              </code>
              {' '}기준입니다.
            </span>
          </div>
        </div>
      )}

      {stale?.isStale && (
        <div className="mb-4 flex flex-wrap items-start gap-3 border border-amber-400 bg-amber-50 px-4 py-3 rounded-sm">
          <span className="pm-info-mark text-amber-700" aria-hidden>!</span>
          <div className="flex-1 min-w-[240px] text-sm">
            <span className="font-bold text-amber-800">
              분석 이후 레포지토리가 변경되었습니다
            </span>
            <span className="text-amber-800">
              {' '}— 분석 시점 커밋{' '}
              <code className="font-mono text-xs bg-white border border-amber-200 px-1 rounded-xs">
                {stale.analyzedCommit.slice(0, 7)}
              </code>
              {stale.repoCurrentCommit && (
                <>
                  {' '}→ 현재{' '}
                  <code className="font-mono text-xs bg-white border border-amber-200 px-1 rounded-xs">
                    {stale.repoCurrentCommit.slice(0, 7)}
                  </code>
                </>
              )}
              {stale.commitsBehind != null && stale.commitsBehind > 0 && (
                <> ({stale.commitsBehind}커밋 뒤처짐)</>
              )}
              . 최신 상태를 반영하려면 재분석하세요.
            </span>
          </div>
          <button
            onClick={() => navigate('/repos')}
            className="bp-btn bp-btn-danger shrink-0 text-xs px-3 py-1.5"
          >
            재분석
          </button>
        </div>
      )}

      {/* ── 도면 표제란 ─────────────────────────────────────── */}
      <div className="pm-analysis-context bp-sheet mb-4">
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-slate-200">
          <button
            onClick={() => setConfirmReselect(true)}
            className="bp-fig hover:text-slate-800 transition-colors"
          >
            ← 다른 레포 분석
          </button>
          <button
            onClick={() => setManifestOpen(true)}
            className="bp-fig hover:text-slate-800 transition-colors flex items-center gap-1.5"
            title="어떤 파일을 읽고 건너뛰었는지 보기"
          >
            수집 매니페스트
          </button>
        </div>
        <dl className="pm-context-fields">
          <TitleField label="저장소" value={detail.data?.repository ?? '—'} mono />
          <TitleField label="브랜치" value={detail.data?.branch ?? '—'} mono />
          <TitleField
            label="커밋"
            value={detail.data?.commitSha ? detail.data.commitSha.slice(0, 7) : '—'}
            mono
          />
          <TitleField label="분석 모드" value={detail.data?.mode ?? '—'} mono />
        </dl>
      </div>

      {/* ── 요약 지표 ───────────────────────────────────────── */}
      <ResultSummary id={id!} />

      {/* ── 도면 탭 ─────────────────────────────────────────── */}
      <nav className="pm-result-tabs" aria-label="분석 결과">
        {TABS.map((t) => (
          <NavLink
            key={t.to}
            to={`/analysis/${id}/${t.to}`}
            className={({ isActive }) =>
              `pm-result-tab${isActive ? ' is-active' : ''}`
            }
          >
            {t.label}
          </NavLink>
        ))}
      </nav>

      <div className="pm-result-content">
        <Outlet />
      </div>

      <ConfirmModal
        open={confirmReselect}
        title="다른 레포 분석"
        message="현재 분석 결과에서 나가 다른 레포지토리를 선택합니다. 이 분석 결과는 유지됩니다."
        confirmLabel="레포 선택으로"
        onConfirm={() => navigate('/repos')}
        onCancel={() => setConfirmReselect(false)}
      />

      {id && (
        <ManifestPanel
          id={id}
          open={manifestOpen}
          onClose={() => setManifestOpen(false)}
        />
      )}
      <ChatLauncher />
      <ChatPanel />
    </div>
  );
}

function TitleField({
  label,
  value,
  mono,
}: {
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className="pm-context-field">
      <dt className="bp-fig">{label}</dt>
      <dd
        className={`mt-1 text-[13px] font-semibold text-slate-800 ${
          mono ? 'font-mono' : ''
        }`}
        title={value}
      >
        {value}
      </dd>
    </div>
  );
}

/**
 * 결과 요약 — 표제란 바로 아래 한 줄.
 *
 * 탭을 열기 전에 "무엇이 몇 건인지"가 먼저 보여야 한다. 수치는 findings 목록에서
 * 직접 세고(단일 원천), 경로·초크포인트는 그래프 응답에서 센다.
 */
function ResultSummary({ id }: { id: string }) {
  const findings = useFindings(id);
  const graph = useGraph(id);

  const items = findings.data?.items ?? [];
  const confirmed = items.filter((f) => f.tier === 'CONFIRMED').length;
  const potential = items.length - confirmed;

  const paths = graph.data?.paths ?? [];
  const chokepoints = new Set(
    paths.map((p) => p.chokePoint).filter((p): p is string => !!p),
  ).size;

  const bySev = SEV_ORDER.map((s) => ({
    key: s,
    label: SEV_KO[s],
    count: items.filter((f) => f.riskLevel === s).length,
  }));
  const loading = findings.isLoading;

  return (
    <section className="pm-summary" aria-label="분석 요약">
      {/* 지표 4칸 */}
      <div className="pm-metrics">
        <Metric
          tone="danger"
          label="확정 위험"
          value={loading ? null : confirmed}
          hint="증명 완료"
        />
        <Metric
          tone="warning"
          label="검토 필요"
          value={loading ? null : potential}
          hint="미결 조건 존재"
        />
        <Metric
          tone="accent"
          label="권한상승 경로"
          value={graph.isLoading ? null : paths.length}
          hint="확정·검토 경로"
        />
        <Metric
          tone="purple"
          label="차단 지점"
          value={graph.isLoading ? null : chokepoints}
          hint="초크포인트"
        />
      </div>

      {/* 심각도 분포 */}
      <div className="pm-severity-distribution">
        <div className="pm-distribution-heading">
          <span className="bp-label">심각도 분포</span>
          <span className="bp-fig">{loading ? '—' : `총 ${items.length}건`}</span>
        </div>
        <div className="pm-distribution-bar" role="img" aria-label={loading ? '심각도 집계 중' : bySev.map(s => `${s.label} ${s.count}건`).join(', ')}>
          {bySev.filter(s => s.count > 0).map(s => (
            <span key={s.key} className={`pm-distribution-segment pm-severity-${s.key}`} style={{ flexGrow: s.count }} />
          ))}
        </div>
        <dl className="pm-distribution-legend">
          {bySev.map(s => (
            <div key={s.key}>
              <dt><span className={`pm-severity-dot pm-severity-${s.key}`} aria-hidden />{s.label}</dt>
              <dd>{loading ? '—' : s.count}</dd>
            </div>
          ))}
        </dl>
      </div>
    </section>
  );
}

function Metric({
  tone,
  label,
  value,
  hint,
}: {
  tone: 'danger' | 'warning' | 'accent' | 'purple';
  label: string;
  value: number | null;
  hint: string;
}) {
  return (
    <div className="pm-metric" data-tone={tone}>
      <div className="bp-fig">{label}</div>
      <div className="pm-metric-value">
        {value === null ? <span className="text-slate-300">—</span> : value}
      </div>
      <div className="pm-metric-hint">{hint}</div>
    </div>
  );
}
