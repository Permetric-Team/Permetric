import { useManifest } from '../hooks/use-analysis-results';

const REASON: Record<string, string> = {
  STATE_EXCLUDED: '상태파일 제외',
  PROVIDER_CACHE: '프로바이더 캐시',
  NON_IAC: 'IaC 아님',
  SYMLINK: '심볼릭 링크',
};

const TYPE_BADGE: Record<string, string> = {
  tf: 'bg-indigo-50 text-indigo-800 border border-indigo-300',
  tfvars: 'bg-sky-50 text-sky-800 border border-sky-300',
  lock: 'bg-slate-100 text-slate-600 border border-slate-200',
};

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  return `${(n / 1024).toFixed(1)} KB`;
}

interface Props {
  id: string;
  open: boolean;
  onClose: () => void;
}

export function ManifestPanel({ id, open, onClose }: Props) {
  const q = useManifest(id, open);
  if (!open) return null;
  const m = q.data;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/35 p-4"
      onClick={onClose}
    >
      <div
        className="bg-white border border-slate-900 max-w-2xl w-full max-h-[85vh] flex flex-col animate-draw-in"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 px-5 py-3.5 border-b border-slate-200">
          <div>
            <span className="bp-label">Ingestion Manifest</span>
            <h3 className="text-sm font-bold text-slate-900 mt-0.5">수집 매니페스트</h3>
            <p className="text-xs text-slate-500 mt-1">
              어떤 파일을 읽고·건너뛰었는지 · 시크릿은 마스킹됨 (D-14)
            </p>
          </div>
          <button
            onClick={onClose}
            className="font-mono text-slate-400 hover:text-slate-900 text-lg leading-none shrink-0"
            aria-label="닫기"
          >
            ✕
          </button>
        </div>

        <div className="overflow-y-auto px-5 py-4 space-y-5 text-sm">
          {q.isLoading && <p className="text-slate-400">불러오는 중…</p>}
          {q.isError && (
            <p className="text-red-600">매니페스트를 불러오지 못했습니다.</p>
          )}

          {m && (
            <>
              {/* 요약 */}
              <div className="grid grid-cols-3 gap-0 border border-slate-200 divide-x divide-slate-100">
                <Stat label="분석 루트" value={m.analyzedRoot || '.'} mono />
                <Stat label="탐지된 루트" value={String(m.detectedRoots.length)} />
                <Stat
                  label="미해석 참조"
                  value={String(m.unresolvedRefs)}
                  warn={m.unresolvedRefs > 0}
                />
              </div>

              {/* 읽은 파일 */}
              <Section title="읽은 파일" count={m.filesRead.length}>
                {m.filesRead.length === 0 ? (
                  <Empty>읽은 파일이 없습니다.</Empty>
                ) : (
                  <table className="w-full text-xs">
                    <tbody>
                      {m.filesRead.map((f) => (
                        <tr key={f.path} className="border-b border-slate-50 last:border-0">
                          <td className="py-1.5 font-mono text-slate-700">{f.path}</td>
                          <td className="py-1.5 w-16">
                            <span
                              className={`bp-tag ${
                                TYPE_BADGE[f.type] || 'bg-slate-100 text-slate-600 border border-slate-200'
                              }`}
                            >
                              {f.type}
                            </span>
                          </td>
                          <td className="py-1.5 w-20 text-right text-slate-400">
                            {fmtBytes(f.bytes)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </Section>

              {/* 건너뛴 파일 */}
              <Section title="건너뛴 파일" count={m.filesSkipped.length}>
                {m.filesSkipped.length === 0 ? (
                  <Empty>건너뛴 파일이 없습니다.</Empty>
                ) : (
                  <table className="w-full text-xs">
                    <tbody>
                      {m.filesSkipped.map((f) => (
                        <tr
                          key={f.path + f.reason}
                          className="border-b border-slate-50 last:border-0"
                        >
                          <td className="py-1.5 font-mono text-slate-500">{f.path}</td>
                          <td className="py-1.5 w-32 text-right">
                            <span className="bp-tag bg-amber-50 text-amber-800 border border-amber-300">
                              {REASON[f.reason] || f.reason}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </Section>

              {/* 시크릿 플래그 */}
              {m.secretsFlagged.length > 0 && (
                <Section title="시크릿 플래그" count={m.secretsFlagged.length} danger>
                  <table className="w-full text-xs">
                    <tbody>
                      {m.secretsFlagged.map((s, i) => (
                        <tr
                          key={i}
                          className="border-b border-red-50 last:border-0"
                        >
                          <td className="py-1.5 font-mono text-slate-600">
                            {s.path}:{s.line}
                          </td>
                          <td className="py-1.5 text-red-600">{s.kind}</td>
                          <td className="py-1.5 text-right font-mono text-red-500">
                            {s.value}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <p className="text-[11px] text-slate-400 mt-2">
                    값은 마스킹되어 저장·전송되지 않습니다.
                  </p>
                </Section>
              )}

              {/* 미지원 구성 */}
              {m.unsupportedDetected.length > 0 && (
                <Section title="미지원·확장 지점" count={m.unsupportedDetected.length}>
                  <div className="flex flex-wrap gap-1.5">
                    {m.unsupportedDetected.map((u) => (
                      <span
                        key={u}
                        className="bp-tag bg-slate-100 text-slate-600 border border-slate-200"
                      >
                        {u}
                      </span>
                    ))}
                  </div>
                  <p className="text-[11px] text-slate-400 mt-2">
                    완전 평가하지 못한 구성은 숨기지 않고 노출합니다(완전성).
                  </p>
                </Section>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}

function Stat({
  label,
  value,
  mono,
  warn,
}: {
  label: string;
  value: string;
  mono?: boolean;
  warn?: boolean;
}) {
  return (
    <div className="px-3.5 py-2.5 min-w-0">
      <div className="bp-fig">{label}</div>
      <div
        className={`mt-1 text-sm font-semibold truncate ${mono ? 'font-mono' : ''} ${
          warn ? 'text-amber-700' : 'text-slate-800'
        }`}
      >
        {value}
      </div>
    </div>
  );
}

function Section({
  title,
  count,
  danger,
  children,
}: {
  title: string;
  count: number;
  danger?: boolean;
  children: React.ReactNode;
}) {
  return (
    <div>
      <div className="flex items-center gap-2.5 mb-2">
        <h4 className={`bp-label whitespace-nowrap ${danger ? 'text-red-600' : ''}`}>
          {title}
        </h4>
        <span className="bp-fig tabular-nums">{count}</span>
        <span className="h-px flex-1 bg-slate-200" aria-hidden />
      </div>
      {children}
    </div>
  );
}

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="text-xs text-slate-400">{children}</p>;
}
