import { useEffect, useMemo, useState } from 'react';
import { useParams, useSearchParams } from 'react-router-dom';
import { useIsmsPReport } from './api/use-ismsp-report';
import {
  compareControlId,
  countAutoAnalyzed,
  countByCategory,
  countNotApplicable,
  filterByCategory,
  matchesCategory,
  selectActionItems,
  type ViewCategory,
} from './ismsp-model';
import { IsmsPActionItems } from './ui/ismsp-action-items';
import { IsmsPControlDrawer } from './ui/ismsp-control-drawer';
import { IsmsPControlTable } from './ui/ismsp-control-table';
import { IsmsPHeader } from './ui/ismsp-header';

/**
 * ISMS-P 보안 점검 보고서 — /analysis/:id/isms-p
 *
 * 대화형 RAG 근거 카드에서 `?highlight=<controlId>`로 이동하면
 * 해당 통제항목 상세 Drawer를 자동으로 연다.
 */
export function IsmsPReportPage() {
  const { id } = useParams<{ id: string }>();
  const [searchParams] = useSearchParams();
  const highlightId = searchParams.get('highlight');
  const { data, isLoading, isError } = useIsmsPReport(id!);

  // 기본 필터: 자동 분석 전체 — 깨끗한 레포에서도 첫 화면이 비어 보이지 않음
  const [category, setCategory] = useState<ViewCategory>('AUTO_ALL');
  const [keyword, setKeyword] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [includeNotApplicable, setIncludeNotApplicable] = useState(false);

  const controls = useMemo(
    () => (data?.controls ?? []).slice().sort((a, b) => compareControlId(a.controlId, b.controlId)),
    [data],
  );
  const categoryCounts = useMemo(() => countByCategory(controls), [controls]);
  const autoCount = useMemo(() => countAutoAnalyzed(controls), [controls]);
  const visible = useMemo(
    () => filterByCategory(controls, category, keyword),
    [controls, category, keyword],
  );
  const actionItems = useMemo(
    () => selectActionItems(controls, includeNotApplicable),
    [controls, includeNotApplicable],
  );
  const notApplicableCount = useMemo(() => countNotApplicable(controls), [controls]);
  const selected = useMemo(
    () => controls.find((c) => c.controlId === selectedId) ?? null,
    [controls, selectedId],
  );

  /*
   * 채팅 RAG에서 /isms-p?highlight=2.5.5 같은 URL로 이동한 경우,
   * 데이터 로딩 완료 후 해당 통제항목을 선택한다.
   */
  useEffect(() => {
    if (!highlightId) {
      return;
    }
    const control = controls.find((item) => item.controlId === highlightId);
    if (!control) {
      return;
    }
    // 선택 항목이 현재 필터에서 숨겨질 수 있으므로, 해당 항목이 실제로
    // 속한 카테고리로 전환한다(예: coverageLevel=NONE 항목은 AUTO_ALL이 아니라
    // MANUAL_ONLY에만 존재하므로 AUTO_ALL로 고정하면 목록에서 사라져 보인다).
    const targetCategory: ViewCategory = matchesCategory(control, 'AUTO_ALL')
      ? 'AUTO_ALL'
      : 'MANUAL_ONLY';
    setCategory(targetCategory);
    setKeyword('');
    setSelectedId(highlightId);
  }, [highlightId, controls]);

  if (isLoading) {
    return <p className="text-slate-400 text-sm">보고서를 불러오는 중…</p>;
  }

  if (isError || !data) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-8 text-center">
        <p className="text-red-600 text-sm font-medium">
          ISMS-P 보고서를 불러오지 못했습니다.
        </p>
        <p className="text-slate-400 text-xs mt-1">
          분석이 완료된 뒤 다시 시도해 주세요.
        </p>
      </div>
    );
  }

  return (
    <div className="pm-report-page">
      <IsmsPHeader
        analysisId={id!}
        metadata={data.metadata}
        categoryCounts={categoryCounts}
        autoCount={autoCount}
        total={controls.length}
        activeCategory={category}
        onSelectCategory={setCategory}
      />

      <IsmsPControlTable
        controls={visible}
        totalCount={controls.length}
        category={category}
        keyword={keyword}
        categoryCounts={categoryCounts}
        onCategoryChange={setCategory}
        onKeywordChange={setKeyword}
        selectedId={selectedId}
        onSelect={setSelectedId}
      />

      <IsmsPActionItems
        items={actionItems}
        notApplicableCount={notApplicableCount}
        includeNotApplicable={includeNotApplicable}
        onToggleNotApplicable={setIncludeNotApplicable}
        onSelect={setSelectedId}
      />

      <IsmsPControlDrawer control={selected} onClose={() => setSelectedId(null)} />
    </div>
  );
}
