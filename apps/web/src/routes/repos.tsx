import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { apiClient, ApiError } from '../shared/api/client';
import {
  useRepositories,
  useBranches,
  useIacRoots,
  type Repository,
} from '../shared/hooks/use-repositories';

type AnalysisMode = 'STATIC' | 'RUNTIME_ENHANCED';

function AnalyzabilityBadge({ value }: { value: Repository['isAnalyzable'] }) {
  const map = {
    true: ['분석 가능', 'bg-emerald-50 text-emerald-800 border-emerald-300'],
    false: ['분석 불가', 'bg-slate-100 text-slate-500 border-slate-200'],
    unknown: ['확인 필요', 'bg-amber-50 text-amber-800 border-dashed border-amber-400'],
  } as const;
  const [label, cls] = map[value];
  return <span className={`bp-tag border ${cls}`}>{label}</span>;
}

function StatusBadge({ status }: { status: string }) {
  const map: Record<string, [string, string]> = {
    SAFE: ['안전', 'bg-emerald-50 text-emerald-800 border-emerald-300'],
    REVIEW: ['검토 필요', 'bg-amber-50 text-amber-800 border-amber-300'],
    VULNERABLE: ['취약', 'bg-red-50 text-red-700 border-red-300'],
    DISCONNECTED: ['연결 끊김', 'bg-slate-100 text-slate-500 border-slate-200'],
    NONE: ['미분석', 'bg-white text-slate-400 border-slate-200'],
  };
  const [label, cls] = map[status] ?? map.NONE;
  return <span className={`bp-tag border ${cls}`}>{label}</span>;
}

function msgOf(e: unknown): string {
  if (e instanceof ApiError) return e.body.detail || e.message;
  return (e as Error)?.message || '오류가 발생했습니다.';
}

/** 도면 소절 제목 — 라벨 + 오른쪽으로 뻗는 괘선. */
function FieldLabel({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex items-center gap-2 mb-1.5">
      <span className="bp-label whitespace-nowrap">{children}</span>
      <span className="h-px flex-1 bg-slate-200" aria-hidden />
    </div>
  );
}

type CtStatus = 'AWAITING_UPLOAD' | 'VALIDATING' | 'PARSING' | 'PARSED' | 'REJECTED';
type UsageSource = 'CLOUDTRAIL' | 'ACCESS_ADVISOR' | 'ACCESS_ANALYZER';
const SOURCE_OPT: [UsageSource, string, string][] = [
  ['CLOUDTRAIL', 'CloudTrail', 'CloudTrail 이벤트 내보내기 — 호출 빈도'],
  ['ACCESS_ADVISOR', 'Access Advisor', 'get-service-last-accessed-details 출력 — 최근 사용'],
  ['ACCESS_ANALYZER', 'Access Analyzer', 'IAM Access Analyzer 미사용 findings'],
];
type Retention = 'IMMEDIATE_PURGE' | 'DAYS_7' | 'DAYS_30';

/** 3.2 CloudTrail 동의 + presigned 3단계 업로드 (비강요). */
function CloudTrailPanel({
  repoId,
  uploadId,
  onReady,
}: {
  repoId: string;
  uploadId: string | null;
  onReady: (id: string | null) => void;
}) {
  const [source, setSource] = useState<UsageSource>('CLOUDTRAIL');
  const [retention, setRetention] = useState<Retention>('IMMEDIATE_PURGE');
  const [mask, setMask] = useState(true);
  const [ack, setAck] = useState(false);
  const [consentId, setConsentId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [fileName, setFileName] = useState<string | null>(null);
  const [status, setStatus] = useState<CtStatus | null>(null);

  async function grantConsent() {
    setBusy(true);
    setErr(null);
    try {
      const res = await apiClient<{ consentId: string }>(
        `/v1/repositories/${repoId}/cloudtrail/consent`,
        {
          method: 'POST',
          body: JSON.stringify({
            purposeAcknowledged: true,
            retention,
            maskAccountId: mask,
          }),
        },
      );
      setConsentId(res.consentId);
    } catch (e) {
      setErr(msgOf(e));
    }
    setBusy(false);
  }

  async function upload(file: File) {
    if (!consentId) return;
    if (!/\.json(\.gz)?$/i.test(file.name)) {
      setErr('허용 확장자: .json, .json.gz');
      return;
    }
    if (file.size > 524288000) {
      setErr('최대 500MB까지 업로드할 수 있습니다.');
      return;
    }
    setBusy(true);
    setErr(null);
    setStatus(null);
    setFileName(file.name);
    onReady(null);
    try {
      const buf = await file.arrayBuffer();
      const intent = await apiClient<{
        uploadId: string;
        presignedUrl: string;
        status: CtStatus;
      }>(`/v1/repositories/${repoId}/cloudtrail/uploads`, {
        method: 'POST',
        body: JSON.stringify({
          consentId,
          fileName: file.name,
          contentType: 'application/octet-stream',
          sizeBytes: file.size,
          source,
        }),
      });
      // presigned 대상에 원본 바이트 직접 전송(운영=S3 / dev=BFF 수신)
      const put = await fetch(intent.presignedUrl, {
        method: 'PUT',
        body: buf,
        headers: { 'Content-Type': 'application/octet-stream' },
      });
      if (!put.ok) throw new Error('업로드 전송에 실패했습니다.');
      let detail = await apiClient<{ status: CtStatus; rejectReason?: string }>(
        `/v1/repositories/${repoId}/cloudtrail/uploads/${intent.uploadId}/complete`,
        { method: 'POST' },
      );
      for (
        let i = 0;
        i < 12 && (detail.status === 'VALIDATING' || detail.status === 'PARSING');
        i += 1
      ) {
        await new Promise((r) => setTimeout(r, 700));
        detail = await apiClient(
          `/v1/repositories/${repoId}/cloudtrail/uploads/${intent.uploadId}`,
        );
      }
      setStatus(detail.status);
      if (detail.status === 'PARSED') onReady(intent.uploadId);
      else setErr(detail.rejectReason || 'CloudTrail 파싱에 실패했습니다.');
    } catch (e) {
      setErr(msgOf(e));
    }
    setBusy(false);
  }

  return (
    <div className="border border-slate-200 bg-white p-3.5 space-y-3.5 rounded-sm">
      <p className="text-[11px] text-slate-500 leading-relaxed">
        실사용 근거를 제공하면 <b className="text-slate-800">미사용 권한 탐지</b>가 활성화됩니다.
        원시 CloudTrail 외에도 더 작은 요약본(Access Advisor / Access Analyzer)을 쓸 수 있습니다.
        제공하지 않아도 STATIC 모드로 완결된 분석을 받을 수 있습니다.
      </p>

      {!consentId && (
        <div>
          <FieldLabel>근거 소스</FieldLabel>
          <div className="flex gap-px bg-slate-200 border border-slate-200">
            {SOURCE_OPT.map(([v, label]) => (
              <button
                key={v}
                type="button"
                onClick={() => setSource(v)}
                className={`flex-1 text-[11px] px-2 py-1.5 transition-colors ${
                  source === v
                    ? 'bg-slate-900 text-white font-bold'
                    : 'bg-white text-slate-500 hover:text-slate-800'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <p className="text-[10px] text-slate-400 mt-1.5 font-mono">
            {SOURCE_OPT.find(([v]) => v === source)?.[2]}
          </p>
        </div>
      )}

      {!consentId && (
        <div className="space-y-3">
          <div>
            <FieldLabel>보존 정책</FieldLabel>
            <div className="flex gap-px bg-slate-200 border border-slate-200">
              {(
                [
                  ['IMMEDIATE_PURGE', '즉시 파기'],
                  ['DAYS_7', '7일'],
                  ['DAYS_30', '30일'],
                ] as [Retention, string][]
              ).map(([v, label]) => (
                <button
                  key={v}
                  type="button"
                  onClick={() => setRetention(v)}
                  className={`flex-1 text-[11px] px-2 py-1.5 transition-colors ${
                    retention === v
                      ? 'bg-slate-900 text-white font-bold'
                      : 'bg-white text-slate-500 hover:text-slate-800'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
          <label className="flex items-center gap-2 text-xs text-slate-600">
            <input
              type="checkbox"
              checked={mask}
              onChange={(e) => setMask(e.target.checked)}
              className="accent-slate-900"
            />
            계정 ID 마스킹
          </label>
          <label className="flex items-start gap-2 text-xs text-slate-600 leading-relaxed">
            <input
              type="checkbox"
              checked={ack}
              onChange={(e) => setAck(e.target.checked)}
              className="accent-slate-900 mt-0.5"
            />
            수집 목적·보존 정책을 확인했으며 로그 제공에 동의합니다.
          </label>
          <button
            type="button"
            disabled={!ack || busy}
            onClick={grantConsent}
            className="bp-btn bp-btn-primary text-xs px-3 py-2"
          >
            {busy ? '처리 중...' : '동의하고 업로드 준비'}
          </button>
        </div>
      )}

      {consentId && (
        <div className="space-y-2">
          <FieldLabel>
            {SOURCE_OPT.find(([v]) => v === source)?.[1]} 파일 (.json / .json.gz, ≤500MB)
          </FieldLabel>
          <input
            type="file"
            accept=".json,.gz,application/json,application/gzip"
            disabled={busy}
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void upload(f);
            }}
            className="block w-full text-xs text-slate-600 file:mr-3 file:border file:border-slate-200 file:bg-white file:px-2.5 file:py-1 file:text-xs file:font-semibold file:text-slate-700 file:rounded-sm"
          />
          {fileName && (
            <p className="text-[11px] text-slate-500 font-mono">
              {fileName} — {busy ? '업로드/파싱 중...' : status ?? ''}
            </p>
          )}
          {uploadId && status === 'PARSED' && (
            <p className="text-[11px] text-emerald-700">
              ✓ 파싱 완료 — 이 로그로 미사용 권한 분석이 활성화됩니다.
            </p>
          )}
        </div>
      )}

      {err && (
        <p className="text-[11px] text-red-700 bg-red-50 border border-red-200 px-2.5 py-1.5 rounded-sm">
          {err}
        </p>
      )}
    </div>
  );
}

interface AnalysisPanelProps {
  repo: Repository;
}

function AnalysisPanel({ repo }: AnalysisPanelProps) {
  const navigate = useNavigate();
  const [branch, setBranch] = useState(repo.defaultBranch);
  const [mode, setMode] = useState<AnalysisMode>('STATIC');
  const [cloudtrailUploadId, setCloudtrailUploadId] = useState<string | null>(null);
  const [rootPath, setRootPath] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);

  const branches = useBranches(repo.id);
  const iacRoots = useIacRoots(repo.id, branch);

  // Auto-select root when single root detected
  const roots = iacRoots.data?.roots ?? [];
  const singleRoot = iacRoots.data?.single;
  const effectiveRootPath = singleRoot ? (roots[0]?.path ?? null) : rootPath;

  // Pre-validation: determine if we can start analysis
  const canStart =
    !!branch &&
    !iacRoots.isLoading &&
    roots.length > 0 &&
    (singleRoot || !!rootPath) &&
    (mode === 'STATIC' || !!cloudtrailUploadId);

  async function startAnalysis() {
    setStarting(true);
    setStartError(null);
    try {
      const res = await apiClient<{ analysisId: string }>('/v1/analyses', {
        method: 'POST',
        body: JSON.stringify({
          repositoryId: repo.id,
          branch,
          mode,
          rootPath: effectiveRootPath,
          cloudtrailUploadId:
            mode === 'RUNTIME_ENHANCED' ? cloudtrailUploadId : null,
        }),
      });
      navigate(`/analyzing/${res.analysisId}`);
    } catch (e) {
      const D17: Record<string, string> = {
        REPO_ACCESS_REVOKED: 'GitHub App 접근이 회수되었습니다 — App을 재설치하세요.',
        REPO_NOT_FOUND: '레포지토리 접근 권한을 확인하세요.',
        BRANCH_NOT_FOUND: '브랜치를 다시 선택하세요.',
        ROOT_SELECTION_REQUIRED: 'Terraform 루트가 여러 개입니다 — 분석할 루트를 선택하세요.',
        UNSUPPORTED_IAC: '분석 가능한 Terraform(*.tf) 파일이 없습니다.',
        CLOUDTRAIL_REQUIRED: 'RUNTIME 모드는 CloudTrail 로그 업로드가 필요합니다.',
        CLOUDTRAIL_NOT_READY: 'CloudTrail 업로드가 아직 준비되지 않았습니다.',
      };
      const code = e instanceof ApiError ? e.body.code : undefined;
      const msg =
        (code && D17[code]) ||
        (e instanceof ApiError ? e.body.detail || e.message : '분석 시작에 실패했습니다.');
      setStartError(msg);
      setStarting(false);
    }
  }

  return (
    <div className="pm-repo-settings border-x border-b border-slate-300 bg-slate-50 p-4 sm:p-5 space-y-5">
      {/* Branch Selector */}
      <div>
        <FieldLabel>분석 브랜치</FieldLabel>
        <select
          value={branch}
          onChange={(e) => {
            setBranch(e.target.value);
            setRootPath(null);
            setStartError(null);
          }}
          className="block w-full text-sm border border-slate-200 rounded-sm px-2.5 py-2 bg-white font-mono focus:border-slate-900 focus:outline-none"
        >
          {branches.isLoading && <option>{repo.defaultBranch}</option>}
          {branches.data?.items.map((b) => (
            <option key={b.name} value={b.name}>
              {b.name}
              {b.isDefault ? ' (기본)' : ''}
            </option>
          ))}
        </select>
      </div>

      {/* IaC Root Detection */}
      <div>
        <FieldLabel>Terraform 루트</FieldLabel>
        {iacRoots.isLoading && (
          <p className="text-xs text-slate-400 font-mono">IaC 구조 감지 중...</p>
        )}
        {iacRoots.isError && (
          <p className="text-xs text-red-600">루트 감지에 실패했습니다.</p>
        )}
        {iacRoots.data && roots.length === 0 && (
          <p className="text-xs text-amber-700 border border-dashed border-amber-400 bg-amber-50 px-2.5 py-1.5 rounded-sm">
            Terraform(*.tf) 파일을 찾을 수 없습니다. 이 브랜치는 분석할 수 없습니다.
          </p>
        )}
        {singleRoot && roots.length === 1 && (
          <p className="text-xs text-emerald-800 font-mono border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 rounded-sm">
            {roots[0].path === '.' ? '루트 디렉토리' : roots[0].path} ({roots[0].fileCount}개 파일)
            {roots[0].hasBackend && ' · backend 설정 있음'}
          </p>
        )}
        {!singleRoot && roots.length > 1 && (
          <select
            value={rootPath ?? ''}
            onChange={(e) => setRootPath(e.target.value || null)}
            className="block w-full text-sm border border-slate-200 rounded-sm px-2.5 py-2 bg-white font-mono focus:border-slate-900 focus:outline-none"
          >
            <option value="">루트를 선택하세요</option>
            {roots.map((r) => (
              <option key={r.path} value={r.path}>
                {r.path === '.' ? '/ (루트)' : r.path} — {r.fileCount}개 파일
                {r.hasBackend ? ' · backend' : ''}
              </option>
            ))}
          </select>
        )}
        {iacRoots.data && (iacRoots.data.unsupportedDetected?.length ?? 0) > 0 && (
          <p className="text-xs text-slate-400 mt-1.5 font-mono">
            미지원 IaC 감지: {iacRoots.data.unsupportedDetected.join(', ')}
          </p>
        )}
      </div>

      {/* Analysis Mode Selector */}
      <div>
        <FieldLabel>분석 모드</FieldLabel>
        <div className="flex gap-px bg-slate-200 border border-slate-200">
          <button
            type="button"
            onClick={() => {
              setMode('STATIC');
              setCloudtrailUploadId(null);
            }}
            className={`flex-1 text-xs px-3 py-2.5 text-left transition-colors ${
              mode === 'STATIC'
                ? 'bg-slate-900 text-white'
                : 'bg-white text-slate-600 hover:text-slate-900'
            }`}
          >
            <div className="font-mono font-bold tracking-wider">STATIC</div>
            <div className="text-[10px] mt-0.5 opacity-70">코드 기반 정적 분석</div>
          </button>
          <button
            type="button"
            onClick={() => setMode('RUNTIME_ENHANCED')}
            className={`flex-1 text-xs px-3 py-2.5 text-left transition-colors ${
              mode === 'RUNTIME_ENHANCED'
                ? 'bg-slate-900 text-white'
                : 'bg-white text-slate-600 hover:text-slate-900'
            }`}
          >
            <div className="font-mono font-bold tracking-wider">RUNTIME</div>
            <div className="text-[10px] mt-0.5 opacity-70">CloudTrail 연동</div>
          </button>
        </div>
        {mode === 'STATIC' && (
          <p className="text-[10px] text-slate-400 mt-1.5 font-mono">
            CloudTrail 미제공 — 미사용 권한 분석은 비활성
          </p>
        )}
      </div>

      {mode === 'RUNTIME_ENHANCED' && (
        <CloudTrailPanel
          repoId={repo.id}
          uploadId={cloudtrailUploadId}
          onReady={setCloudtrailUploadId}
        />
      )}

      {/* Error Display */}
      {startError && (
        <p className="text-xs text-red-700 bg-red-50 border border-red-200 px-3 py-2 rounded-sm">
          {startError}
        </p>
      )}

      {/* Submit */}
      <button
        disabled={!canStart || starting}
        onClick={startAnalysis}
        className="bp-btn bp-btn-primary w-full px-4 py-2.5 text-sm"
      >
        {starting ? '분석 시작 중...' : '분석 시작'}
      </button>
    </div>
  );
}

export function ReposPage() {
  const [q, setQ] = useState('');
  const [selected, setSelected] = useState<string | null>(null);
  const { data, isLoading, isError } = useRepositories({ sort: 'updatedAt', q });

  // Install detection: use server response (installState) rather than stale session cache
  const needsInstall = data?.installState === 'none';

  function select(repo: Repository) {
    setSelected(selected === repo.id ? null : repo.id);
  }

  return (
    <div className="pm-page pm-repos-page max-w-4xl mx-auto p-5 sm:p-8">
      <header className="pm-page-heading mb-6">
        <h1 className="mt-1.5 text-xl font-extrabold text-slate-900">레포지토리 선택</h1>
        <p className="text-slate-600 text-sm mt-1.5 max-w-[62ch] leading-relaxed">
          분석할 레포지토리를 선택하세요. Terraform IaC 코드의 IAM 권한 위험을 분석합니다.
        </p>
      </header>

      {needsInstall && (
        <div className="mb-6 border border-amber-400 bg-amber-50 p-4 rounded-sm">
          <p className="text-amber-900 text-sm font-bold">GitHub App 설치 필요</p>
          <p className="text-amber-800 text-xs mt-1.5 leading-relaxed">
            본인 계정의 레포지토리에 접근하려면 GitHub App을 설치해야 합니다. 설치 시
            원하는 레포만 골라 읽기 전용으로 허용됩니다.
          </p>
          <a
            href="/v1/auth/github/app/install"
            className="mt-2.5 inline-block text-xs font-bold text-amber-900 underline hover:text-amber-700"
          >
            GitHub App 설치하기
          </a>
        </div>
      )}

      <div className="pm-repo-search mb-4 relative">
        <span
          aria-hidden
          className="absolute left-3 top-1/2 -translate-y-1/2 font-mono text-xs text-slate-400"
        >
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5"><circle cx="10.5" cy="10.5" r="6.5" /><path d="m16 16 4 4" strokeLinecap="round" /></svg>
        </span>
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="레포지토리 검색 (owner/repo)"
          aria-label="레포지토리 검색"
          className="w-full pl-8 pr-3 py-2.5 text-sm bg-white border border-slate-200 rounded-sm font-mono placeholder:font-sans placeholder:text-slate-400 focus:outline-none focus:border-slate-900"
        />
      </div>

      {isLoading && (
        <ul className="space-y-2" aria-label="불러오는 중...">
          {[0, 1, 2].map((i) => (
            <li key={i} className="bp-skeleton h-[68px]" />
          ))}
        </ul>
      )}
      {isError && (
        <div className="border border-red-200 bg-red-50 text-red-700 text-sm py-8 text-center rounded-sm">
          레포지토리를 불러오지 못했습니다.
        </div>
      )}
      {data && data.items.length === 0 && !needsInstall && (
        <div className="bp-sheet bp-hatch p-12 text-center">
          <p className="text-slate-500 text-sm bg-white inline-block px-4 py-2 border border-slate-200 rounded-sm">
            {q ? '검색 결과가 없습니다.' : '접근 가능한 레포지토리가 없습니다.'}
          </p>
        </div>
      )}

      <ul className="pm-repo-list space-y-2">
        {data?.items.map((repo) => {
          const open = selected === repo.id;
          return (
            <li key={repo.id}>
              <button
                onClick={() => select(repo)}
                aria-expanded={open}
                className={`pm-repo-row w-full text-left p-4 transition-colors border rounded-sm ${
                  open
                    ? 'bg-white border-slate-900 border-b-slate-300 rounded-b-none font-bold'
                    : 'bg-white border-slate-200 hover:border-slate-400'
                }`}
              >
                <div className="flex items-center justify-between gap-3">
                  <div className="min-w-0 flex items-center gap-2.5">
                    <span
                      aria-hidden
                      className={`font-mono text-xs w-4 shrink-0 ${
                        open ? 'text-slate-900' : 'text-slate-300'
                      }`}
                    >
                      <svg className={open ? 'pm-disclosure is-open' : 'pm-disclosure'} width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5"><path d="m9 5 7 7-7 7" strokeLinecap="round" strokeLinejoin="round" /></svg>
                    </span>
                    <span className="pm-repo-icon" aria-hidden="true"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5"><path d="M5 4h13a1 1 0 0 1 1 1v15H6a3 3 0 0 1-3-3V6a2 2 0 0 1 2-2Z" strokeLinejoin="round"/><path d="M3 16h16M7 4v7l3-2 3 2V4" strokeLinejoin="round"/></svg></span>
                    <div className="min-w-0">
                      <div className="pm-repo-name text-slate-900 truncate">
                        {repo.fullName}
                      </div>
                      <div className="bp-fig mt-1 truncate">
                        {repo.defaultBranch} · 업데이트{' '}
                        {new Date(repo.updatedAt).toLocaleDateString('ko-KR')}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <StatusBadge status={repo.lastAnalysis.status} />
                    <AnalyzabilityBadge value={repo.isAnalyzable} />
                  </div>
                </div>
              </button>

              {open && <AnalysisPanel repo={repo} />}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
