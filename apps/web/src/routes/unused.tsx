import { useParams } from 'react-router-dom';
import {
  useUnusedPermissions,
  type UnusedPermission,
  type UsageManifest,
} from '../shared/hooks/use-analysis-results';
import { ApiError } from '../shared/api/client';

const GRADE: Record<string, [string, string]> = {
  Unused: ['미사용', 'bg-red-50 text-red-700 border-red-300'],
  Low: ['낮음', 'bg-amber-50 text-amber-800 border-amber-300'],
  Medium: ['보통', 'bg-sky-50 text-sky-800 border-sky-300'],
  High: ['높음', 'bg-emerald-50 text-emerald-800 border-emerald-300'],
};
const PRIORITY: Record<string, [string, string]> = {
  CRITICAL_REMOVE: ['즉시 제거', 'bg-red-500 text-white border border-red-500'],
  SCOPE_DOWN: ['축소 검토', 'bg-orange-50 text-orange-800 border border-orange-300'],
  REVIEW: ['제거 검토', 'bg-amber-50 text-amber-800 border border-amber-300'],
  KEEP: ['유지', 'bg-slate-100 text-slate-500 border border-slate-200'],
};
const SOURCE: Record<string, string> = {
  CLOUDTRAIL: 'CloudTrail',
  ACCESS_ADVISOR: 'Access Advisor',
  ACCESS_ANALYZER: 'Access Analyzer',
};

function Badge({ text, cls }: { text: string; cls: string }) {
  return <span className={`bp-tag ${cls}`}>{text}</span>;
}

function signalCell(u: UnusedPermission): string {
  if (u.state === 'UNUSED') return '미사용';
  if (u.signalType === 'FREQUENCY') return `${u.usageCount ?? 0}회`;
  if (u.signalType === 'RECENCY')
    return u.lastUsed ? new Date(u.lastUsed).toLocaleDateString('ko-KR') : '사용';
  return '사용';
}

function ManifestBanner({ m }: { m: UsageManifest }) {
  return (
    <dl className="mb-4 grid grid-cols-2 sm:grid-cols-4 border border-slate-200 bg-white divide-x divide-slate-100">
      <div className="px-3.5 py-2.5">
        <dt className="bp-fig">출처</dt>
        <dd className="mt-0.5 text-xs font-semibold text-slate-800">
          {SOURCE[m.source] ?? m.source}
        </dd>
      </div>
      <div className="px-3.5 py-2.5">
        <dt className="bp-fig">신호</dt>
        <dd className="mt-0.5 text-xs font-semibold text-slate-800">
          {m.signalType === 'FREQUENCY'
            ? '호출 빈도'
            : m.signalType === 'RECENCY'
              ? '최근 사용'
              : '미사용 목록'}
        </dd>
      </div>
      <div className="px-3.5 py-2.5">
        <dt className="bp-fig">기준일</dt>
        <dd className="mt-0.5 text-xs font-semibold text-slate-800 font-mono">
          {m.asOf ? new Date(m.asOf).toLocaleDateString('ko-KR') : '—'}
        </dd>
      </div>
      <div className="px-3.5 py-2.5">
        <dt className="bp-fig">매칭</dt>
        <dd className="mt-0.5 text-xs font-semibold text-slate-800 font-mono tabular-nums">
          {m.matched.length}
          {m.unmatched.length > 0 && (
            <span className="text-amber-700"> · 미매칭 {m.unmatched.length}</span>
          )}
        </dd>
      </div>
    </dl>
  );
}

function LockedCard() {
  return (
    <div className="max-w-2xl mx-auto mt-4 border border-slate-300 bp-hatch p-6 rounded-sm">
      <div className="bg-white border border-slate-200 p-6 text-center rounded-sm">
        <div className="font-mono text-2xl text-slate-400 mb-2">▨</div>
        <h2 className="text-base font-bold text-slate-900">
          미사용 권한 탐지 — 잠금 (STATIC 모드)
        </h2>
        <p className="text-sm text-slate-600 mt-2.5 leading-relaxed">
          실사용 데이터가 없어 미사용 권한을 판정할 수 없습니다. RUNTIME 모드로 CloudTrail /
          Access Advisor / Access Analyzer 중 하나를 제공하면 활성화됩니다.
        </p>
      </div>
    </div>
  );
}

export function UnusedPage() {
  const { id } = useParams<{ id: string }>();
  const q = useUnusedPermissions(id ?? '');

  if (q.error instanceof ApiError && q.error.status === 423) return <LockedCard />;
  if (q.isLoading)
    return (
      <div className="space-y-2">
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className="bp-skeleton h-10" />
        ))}
      </div>
    );
  if (q.isError)
    return (
      <p className="text-sm text-red-700 border border-red-200 bg-red-50 px-3 py-2.5 rounded-sm">
        미사용 권한을 불러오지 못했습니다.
      </p>
    );

  const items: UnusedPermission[] = q.data?.items ?? [];
  const manifest = q.data?.manifest ?? null;
  const criticalCount = items.filter(
    (u) => u.removalPriority === 'CRITICAL_REMOVE',
  ).length;

  return (
    <div>
      {manifest && <ManifestBanner m={manifest} />}
      <p className="text-xs text-slate-600 mb-3.5 leading-relaxed max-w-[80ch]">
        부여된 권한을 실사용과 대조한 결과입니다. 미사용(0회/미접근)은 제거 후보이며,
        <b className="text-red-600"> 증명된 위험 권한이 미사용이면 즉시 제거</b> 대상입니다
        {criticalCount > 0 && ` (즉시 제거 ${criticalCount}건).`}
      </p>

      {items.length === 0 ? (
        <div className="border border-emerald-300 bg-emerald-50 p-6 text-center rounded-sm">
          <p className="text-sm text-emerald-800 font-semibold">
            분석 범위 내 미사용/과다권한 항목이 없습니다.
          </p>
        </div>
      ) : (
        <div className="pm-native-data-table overflow-x-auto border border-slate-200 bg-white">
          <table className="bp-table min-w-full text-sm">
            <thead>
              <tr>
                <th>우선순위</th>
                <th>주체</th>
                <th>서비스</th>
                <th>상태</th>
                <th>사용 신호</th>
                <th>등급</th>
                <th>근거</th>
              </tr>
            </thead>
            <tbody>
              {items.map((u, i) => {
                const [pl, pc] = PRIORITY[u.removalPriority] ?? PRIORITY.KEEP;
                const [gl, gc] = GRADE[u.grade] ?? ['-', 'bg-slate-50 text-slate-500 border-slate-200'];
                const crit = u.removalPriority === 'CRITICAL_REMOVE';
                return (
                  <tr
                    key={`${u.principal}-${u.service}-${i}`}
                    className={crit ? 'bg-red-50/70' : undefined}
                  >
                    <td>
                      <Badge text={pl} cls={pc} />
                    </td>
                    <td className="text-slate-800">
                      {u.principal.split('.').pop()}
                      {!u.usageMatched && (
                        <span className="ml-1 bp-fig">(추정)</span>
                      )}
                    </td>
                    <td className="font-mono text-xs text-slate-600">{u.service}</td>
                    <td className="text-xs">
                      {u.state === 'UNUSED' ? (
                        <span className="text-red-700 font-bold">미사용</span>
                      ) : (
                        <span className="text-slate-500">사용</span>
                      )}
                    </td>
                    <td className="text-xs text-slate-500 font-mono tabular-nums">
                      {signalCell(u)}
                    </td>
                    <td>
                      <Badge text={gl} cls={`border ${gc}`} />
                    </td>
                    <td className="text-xs text-slate-500">
                      {u.riskFinding ? (
                        <span className="text-red-700 font-mono">
                          {u.riskFinding.rule} ({u.riskFinding.tier})
                        </span>
                      ) : (
                        <span className="text-slate-300">—</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {manifest && manifest.unmatched.length > 0 && (
        <p className="mt-3 bp-fig leading-relaxed">
          판정 유보(사용 데이터 미매칭):{' '}
          {manifest.unmatched.map((p) => p.split('.').pop()).join(', ')}
        </p>
      )}
    </div>
  );
}
