import { NativeIcon } from '../../../shared/ui/native-icon';
import { useEffect, useRef, useState, type KeyboardEvent } from 'react';
import { useIsmsPExport } from '../api/use-ismsp-report';
import type { IsmsPExportOptions, IsmsPReportMetadata } from '../api/types';
import {
  VIEW_CATEGORY_LABEL,
  VIEW_CATEGORY_ORDER,
  formatAnalyzedAt,
  type ViewCategory,
} from '../ismsp-model';

/** 카테고리별 카드 톤·설명(용어·색은 여기 단일 정의). */
const CARD_TONE: Record<ViewCategory, string> = {
  ACTION_REQUIRED: 'pm-tone-danger',
  SATISFIED: 'pm-tone-success',
  AUTO_ALL: 'pm-tone-accent',
  MANUAL_ONLY: 'pm-tone-neutral',
};

const CARD_VALUE: Record<ViewCategory, string> = {
  ACTION_REQUIRED: 'text-red-600',
  SATISFIED: 'text-emerald-700',
  AUTO_ALL: 'text-slate-900',
  MANUAL_ONLY: 'text-slate-500',
};

const CARD_HINT: Record<ViewCategory, string> = {
  ACTION_REQUIRED: '위반이 확정돼 조치가 필요',
  SATISFIED: '자동 판정으로 기준 만족',
  AUTO_ALL: 'IaC 코드로 자동 판정한 항목',
  MANUAL_ONLY: '정책·문서·담당자 확인',
};

/** 커버리지 막대의 채움 — 조치/충족은 색, 수동은 해칭(빗금). */
const BAR_FILL: Record<ViewCategory, string> = {
  ACTION_REQUIRED: 'bg-red-500',
  SATISFIED: 'bg-emerald-600',
  AUTO_ALL: 'bg-slate-400',
  MANUAL_ONLY: 'bg-slate-200',
};

interface Props {
  analysisId: string;
  metadata: IsmsPReportMetadata;
  categoryCounts: Record<ViewCategory, number>;
  autoCount: number;
  total: number;
  activeCategory: ViewCategory;
  onSelectCategory: (c: ViewCategory) => void;
}

export function IsmsPHeader({
  analysisId,
  metadata,
  categoryCounts,
  autoCount,
  total,
  activeCategory,
  onSelectCategory,
}: Props) {
  const manualCount = total - autoCount;

  // 커버리지 막대 구성: 조치 필요 → 충족 → 나머지 자동 → 수동(해칭)
  const action = categoryCounts.ACTION_REQUIRED;
  const satisfied = categoryCounts.SATISFIED;
  const otherAuto = Math.max(0, autoCount - action - satisfied);
  const segments: Array<{ cat: ViewCategory; label: string; count: number }> = [
    { cat: 'ACTION_REQUIRED', label: '조치 필요', count: action },
    { cat: 'SATISFIED', label: '기준 충족', count: satisfied },
    { cat: 'AUTO_ALL', label: '기타 자동 판정', count: otherAuto },
    { cat: 'MANUAL_ONLY', label: '수동 점검', count: manualCount },
  ];

  return (
    <div className="pm-report-header mb-5">
      <div className="pm-report-titlebar flex items-start justify-between gap-4 mb-3.5">
        <div>
          <span className="bp-label">ISMS-P Compliance Report</span>
          <h2 className="mt-1 text-base font-extrabold text-slate-900">
            ISMS-P 보안 점검 보고서
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            IaC 자동 분석 결과를 ISMS-P 통제항목({total}개) 축으로 재구성한 결과입니다.
          </p>
        </div>
        <ExportMenu analysisId={analysisId} />
      </div>

      {/* 분석 메타 — 도면 표제란 */}
      <dl className="pm-report-metadata border border-slate-200 bg-white grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-slate-100 mb-3">
        <Meta label="분석 일시" value={formatAnalyzedAt(metadata.analyzedAt)} />
        <Meta label="대상 Repository" value={metadata.targetRepo} mono />
        <Meta label="커밋" value={metadata.commitHash.slice(0, 7)} mono />
      </dl>

      {/* 분석 범위 안내 — 자동/수동 개수를 명시(요구사항 2·7) */}
      <div className="pm-report-scope flex items-start gap-2.5 border border-slate-200 bg-slate-50 px-4 py-3 mb-3 rounded-sm">
        <NativeIcon name="info" className="shrink-0 text-slate-500" />
        <p className="text-xs text-slate-600 leading-relaxed">
          IaC 코드만으로 자동 판정 가능한 통제항목은 <b className="text-slate-900">{autoCount}개</b>이며,
          나머지 <b className="text-slate-900">{manualCount}개</b>는 정책·문서·담당자 확인 등 추가 증적 확인이
          필요한 <b className="text-slate-900">수동 점검 대상</b>입니다. 본 보고서는 전체 ISMS-P 인증
          범위를 대체하지 않습니다.
        </p>
      </div>

      {/* 요약 카드 4장 — 클릭 시 하단 필터와 연동(요구사항 1·4) */}
      <div className="pm-report-stats grid grid-cols-2 lg:grid-cols-4 gap-3 mb-3">
        {VIEW_CATEGORY_ORDER.map((cat) => {
          const active = activeCategory === cat;
          return (
            <button
              key={cat}
              type="button"
              onClick={() => onSelectCategory(cat)}
              aria-pressed={active}
              className={`pm-report-stat text-left ${
                CARD_TONE[cat]
              } ${
                active
                  ? 'is-active'
                  : ''
              }`}
            >
              <div className="bp-fig truncate">{VIEW_CATEGORY_LABEL[cat]}</div>
              <div
                className={`mt-1 font-mono text-2xl font-bold tabular-nums leading-none ${CARD_VALUE[cat]}`}
              >
                {categoryCounts[cat]}
                <span className="ml-1 text-xs font-normal text-slate-400">/ {total}</span>
              </div>
              <div className="mt-1.5 text-[11px] text-slate-400">{CARD_HINT[cat]}</div>
            </button>
          );
        })}
      </div>

      {/* 자동 판정 커버리지 — 101개 통제항목을 한 줄로 (요구사항: 가독성) */}
      <div className="pm-report-coverage border border-slate-200 bg-white px-4 py-3.5">
        <div className="flex items-center justify-between mb-2.5">
          <span className="bp-label">자동 판정 커버리지</span>
          <span className="bp-fig tabular-nums">총 {total}개 항목</span>
        </div>
        <div className="pm-report-coverage-bar flex h-4 overflow-hidden" role="img"
          aria-label={segments.map((s) => `${s.label} ${s.count}건`).join(', ')}>
          {segments.map((s, i) =>
            s.count > 0 ? (
              <span
                key={s.cat}
                title={`${s.label} ${s.count}건`}
                className={`block origin-left ${BAR_FILL[s.cat]} ${
                  i > 0 ? 'border-l border-slate-300' : ''
                }`}
                style={{
                  width: `${(s.count / Math.max(1, total)) * 100}%`,
                  animationDelay: `${i * 70}ms`,
                }}
              />
            ) : null,
          )}
        </div>
        <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1">
          {segments.map((s) => (
            <span key={s.cat} className="flex items-center gap-1.5 bp-fig">
              <span
                className={`inline-block w-2.5 h-2.5 border border-slate-300 ${BAR_FILL[s.cat]}`}
                aria-hidden
              />
              {s.label} <span className="tabular-nums text-slate-700 font-bold">{s.count}</span>
            </span>
          ))}
        </div>
      </div>
    </div>
  );
}

function Meta({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="px-4 py-2.5 min-w-0">
      <dt className="bp-fig">{label}</dt>
      <dd
        className={`mt-1 text-[13px] font-semibold text-slate-800 break-all ${
          mono ? 'font-mono' : ''
        }`}
      >
        {value}
      </dd>
    </div>
  );
}

/* ── 내보내기 드롭다운 ─────────────────────────────────── */

/** 형식 코드는 IsmsPExportOptions['format']과 동일 값만 허용(단일 출처). */
interface ExportMenuItem {
  format: IsmsPExportOptions['format'];
  labelKo: string;
  extensionHint: string;
}

const EXPORT_MENU_ITEMS: ExportMenuItem[] = [
  { format: 'PDF_DOWNLOAD', labelKo: 'PDF 다운로드', extensionHint: '.pdf' },
  { format: 'DOCX', labelKo: 'Word 문서', extensionHint: '.docx' },
  { format: 'XLSX', labelKo: 'Excel 통합문서', extensionHint: '.xlsx' },
  { format: 'CSV', labelKo: 'CSV', extensionHint: '.csv' },
  { format: 'JSON', labelKo: '원본 데이터', extensionHint: '.json' },
];

/** includeEvidence/includeExplanation은 UI 미노출, 항상 true 고정. */
const FIXED_EXPORT_OPTIONS = { includeEvidence: true, includeExplanation: true } as const;

function ExportMenu({ analysisId }: { analysisId: string }) {
  const [open, setOpen] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const itemRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const exportMutation = useIsmsPExport(analysisId);

  // 바깥 클릭으로 닫기
  useEffect(() => {
    if (!open) return;
    function handlePointerDown(event: MouseEvent) {
      if (!containerRef.current?.contains(event.target as Node)) {
        setOpen(false);
      }
    }
    document.addEventListener('mousedown', handlePointerDown);
    return () => document.removeEventListener('mousedown', handlePointerDown);
  }, [open]);

  // 열릴 때 첫 항목으로 포커스 이동
  useEffect(() => {
    if (open) itemRefs.current[0]?.focus();
  }, [open]);

  function closeAndReturnFocus() {
    setOpen(false);
    triggerRef.current?.focus();
  }

  function handleMenuKeyDown(event: KeyboardEvent) {
    const items = itemRefs.current;
    const currentIndex = items.findIndex((el) => el === document.activeElement);
    if (event.key === 'Escape') {
      event.preventDefault();
      closeAndReturnFocus();
    } else if (event.key === 'ArrowDown') {
      event.preventDefault();
      items[(currentIndex + 1) % items.length]?.focus();
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      items[(currentIndex - 1 + items.length) % items.length]?.focus();
    }
  }

  async function handleSelect(item: ExportMenuItem) {
    setErrorMessage(null);
    const options: IsmsPExportOptions = { format: item.format, ...FIXED_EXPORT_OPTIONS };
    try {
      await exportMutation.mutateAsync(options);
      setOpen(false);
    } catch {
      // 다운로드 실패는 메뉴를 닫지 않고 인라인으로 알린다 — 다른 형식을 바로 다시 시도할 수 있게.
      setErrorMessage(`${item.labelKo} 내보내기에 실패했습니다. 다시 시도해 주세요.`);
    }
  }

  return (
    <div className="relative shrink-0" ref={containerRef}>
      <button
        ref={triggerRef}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="bp-btn bp-btn-primary text-xs px-3 py-2"
      >
        <NativeIcon name="download" />
        보고서 내보내기
        <NativeIcon name="right" className="rotate-90 w-3.5 h-3.5 opacity-70" />
      </button>

      {open && (
        <ul
          role="menu"
          aria-label="보고서 내보내기 형식"
          onKeyDown={handleMenuKeyDown}
          className="pm-native-menu absolute right-0 mt-1 w-52 border border-slate-300 bg-white py-1 z-20 rounded-sm"
        >
          {EXPORT_MENU_ITEMS.map((item, index) => {
            const isPending = exportMutation.isPending && exportMutation.variables?.format === item.format;
            return (
              <li key={item.format} role="none">
                <button
                  ref={(el) => {
                    itemRefs.current[index] = el;
                  }}
                  role="menuitem"
                  type="button"
                  disabled={exportMutation.isPending}
                  onClick={() => handleSelect(item)}
                  className="w-full flex items-center justify-between gap-2 px-3 py-2 text-xs text-left text-slate-700 hover:bg-slate-50 disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  <span>{item.labelKo}</span>
                  {isPending ? (
                    <span
                      aria-hidden="true"
                      className="h-3 w-3 border-2 border-slate-200 border-t-slate-900 animate-spin"
                    />
                  ) : (
                    <span className="text-slate-400 font-mono">{item.extensionHint}</span>
                  )}
                </button>
              </li>
            );
          })}
        </ul>
      )}

      {errorMessage && (
        <p role="alert" className="absolute right-0 mt-1 w-56 text-[11px] text-red-700">
          {errorMessage}
        </p>
      )}
    </div>
  );
}
