import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import sampleReport from './api/sample-report.json';
import { IsmsPReportPage } from './ismsp-report-page';
import { IsmsPControlDrawer } from './ui/ismsp-control-drawer';
import { EXPLANATION_EMPTY } from './ismsp-model';
import type { IsmsPControlResult } from './api/types';

// ISMS-P 데이터 소스를 목데이터로 고정 — 테스트는 API 서버·환경 감지에
// 의존하지 않고 sample-report.json으로 결정론적으로 검증한다.
// (운영 코드의 USE_MOCK 값과 무관하게 테스트에서는 항상 목데이터)
vi.mock('./api/ismsp-source', () => ({
  fetchIsmsPReport: () => {
    const raw = sampleReport as unknown as {
      metadata: { analyzedAt: string; targetRepo: string; commitHash: string };
    };
    const isPlaceholder = (v: string) => !v || v.startsWith('<');
    return Promise.resolve({
      ...(sampleReport as object),
      metadata: {
        analyzedAt: isPlaceholder(raw.metadata.analyzedAt)
          ? '2026-07-23T07:16:55Z'
          : raw.metadata.analyzedAt,
        targetRepo: raw.metadata.targetRepo,
        commitHash: isPlaceholder(raw.metadata.commitHash)
          ? 'a1b2c3d4e5f6a7b8c9d0'
          : raw.metadata.commitHash,
      },
    });
  },
  exportIsmsPReport: () => Promise.resolve(),
}));

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/analysis/a1/isms-p']}>
        <Routes>
          <Route path="/analysis/:id/isms-p" element={<IsmsPReportPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

/**
 * 입력·클릭 헬퍼.
 *
 * 이 프로젝트는 `@testing-library/user-event`를 의존성에 두지 않으므로
 * `fireEvent`만 사용한다. 제어 컴포넌트(value+onChange) 기준으로는
 * change 이벤트 한 번이 실제 입력과 동일하게 동작한다.
 */
function typeInto(el: HTMLElement, value: string) {
  fireEvent.change(el, { target: { value } });
}

function click(el: HTMLElement) {
  fireEvent.click(el);
}

/**
 * 수동 점검 대상(NONE) 항목의 상세를 여는 헬퍼.
 *
 * 기본 필터가 '자동 분석 전체'(안 B)라 NONE 항목은 목록에 없다.
 * 먼저 '수동 점검 대상' 필터(칩)로 전환한 뒤 검색해야 한다.
 */
async function openManualItemDetail(controlId: string) {
  // 데이터 로딩이 끝나야 카드·Pill이 렌더된다. 헤더 등장으로 로딩 완료를 대기.
  await screen.findByText('ISMS-P 보안 점검 보고서');
  const pills = screen.getAllByText('수동 점검 대상');
  click(pills[pills.length - 1]); // 마지막 = 목록 상단 칩
  const input = await screen.findByPlaceholderText('항목 코드 또는 항목명 검색');
  typeInto(input, controlId);
  click(screen.getAllByText('상세 →')[0]);
}

describe('ISMS-P 보고서 화면', () => {
  it('헤더·요약 카드·범위 안내를 렌더링한다', async () => {
    renderPage();
    expect(await screen.findByText('ISMS-P 보안 점검 보고서')).toBeTruthy();
    expect(screen.getByText(/전체 ISMS-P 인증 범위를 대체하지 않습니다/)).toBeTruthy();
    expect(screen.getByText('repo9-s3-exposure')).toBeTruthy();

    // 요약 카드 4장 — 조치 필요 / 자동 검증 충족 / 자동 분석 전체 / 수동 점검 대상
    expect(screen.getAllByText('조치 필요').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('자동 검증 충족').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('자동 분석 전체').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('수동 점검 대상').length).toBeGreaterThanOrEqual(1);
  });

  it('분석 범위 안내에 자동/수동 항목 수를 명시한다', async () => {
    renderPage();
    await screen.findByText('ISMS-P 보안 점검 보고서');
    // 샘플(repo9): 자동 14 / 수동 87
    expect(screen.getByText(/자동 판정 가능한 통제항목은/)).toBeTruthy();
    expect(screen.getByText('14개')).toBeTruthy();
    expect(screen.getByText('87개')).toBeTruthy();
  });

  it('기본 필터(자동 분석 전체)로 14개 항목을 목록에 렌더링한다', async () => {
    renderPage();
    await screen.findByText('ISMS-P 항목 목록');
    // 안 B: 기본 진입 시 자동 분석 대상(14개)만 표시 (NONE 87 제외)
    expect(screen.getByText('14 / 101')).toBeTruthy();
  });

  it('수동 점검 대상 필터를 누르면 87개로 전환된다', async () => {
    renderPage();
    await screen.findByText('ISMS-P 항목 목록');
    // Pill 필터(목록 상단)에서 '수동 점검 대상' 선택
    const pills = screen.getAllByText('수동 점검 대상');
    click(pills[pills.length - 1]); // 카드/칩 중 칩(마지막)
    expect(await screen.findByText('87 / 101')).toBeTruthy();
  });

  it('검색어로 항목을 필터링한다', async () => {
    renderPage();
    const input = await screen.findByPlaceholderText('항목 코드 또는 항목명 검색');
    typeInto(input, '2.5.5');
    // 기본 필터(자동 분석 전체) 안에서 검색 → 1건
    expect(screen.getByText('1 / 101')).toBeTruthy();
    const table = screen.getByRole('table');
    expect(within(table).getByText('특수 계정 및 권한 관리')).toBeTruthy();
    expect(within(table).queryByText('사용자 계정 관리')).toBeNull();
  });

  it('일치하는 항목이 없으면 빈 상태를 보여준다', async () => {
    renderPage();
    const input = await screen.findByPlaceholderText('항목 코드 또는 항목명 검색');
    typeInto(input, 'zzzzz');
    expect(screen.getByText('조건에 맞는 항목이 없습니다.')).toBeTruthy();
  });

  it('상세 Drawer에서 판정 근거와 증적을 보여준다', async () => {
    renderPage();
    const input = await screen.findByPlaceholderText('항목 코드 또는 항목명 검색');
    typeInto(input, '2.5.5');
    click(screen.getAllByText('상세 →')[0]);

    expect(await screen.findByText('판정 이유')).toBeTruthy();
    expect(screen.getByText('분석 근거')).toBeTruthy();
    expect(screen.getByText('연결된 Finding')).toBeTruthy();
    expect(screen.getByText('개선 권고')).toBeTruthy();
    expect(screen.getByText('담당자 확인 항목')).toBeTruthy();
    // RAG 설명은 상단 "요약" 박스로 표시된다
    expect(screen.getByText('요약')).toBeTruthy();
    // decisionTrace 실제 단계가 노출되는지
    expect(screen.getByText('서비스 와일드카드 액션')).toBeTruthy();
  });

  it('explanationKo가 null이면 안내 문구로 대체한다', async () => {
    // 운영에서 explanationKo는 후처리로 항상 채워지지만, 계약상 null이 허용되고
    // (types.ts: string | null) withExplanations 미적용 등으로 null이 화면까지
    // 올 수 있다. Drawer의 방어 로직을 단위로 검증한다(목데이터엔 null이 없으므로).
    const control: IsmsPControlResult = {
      controlId: '9.9.9',
      controlNameKo: '테스트 항목',
      coverageLevel: 'FULL',
      status: 'NEEDS_REVIEW',
      relatedRiskDetected: true,
      inputAssessment: { state: 'AVAILABLE', missingInputs: [] },
      autoScope: null,
      findings: [],
      riskCount: null,
      judgmentReasonKo: '테스트 판정 이유',
      remediationKo: null,
      manualCheckpoints: [],
      requiredEvidence: [],
      relatedRegulations: null,
      explanationKo: null,
      explanationSource: null,
    };
    render(<IsmsPControlDrawer control={control} onClose={() => {}} />);
    expect(screen.getByText(EXPLANATION_EMPTY)).toBeTruthy();
  });

  it('조치 필요 카드는 위반 확정(4건)만 센다 — 근거 부족은 제외', async () => {
    // 카드 "조치 필요" = NEEDS_REVIEW && relatedRiskDetected=true 만.
    // INSUFFICIENT_EVIDENCE(위험 신호 있어도 보류)·입력 부족은 제외되어
    // "보안 위반 13건"으로 오해되지 않도록 한다.
    renderPage();
    await screen.findByText('ISMS-P 보안 점검 보고서');
    // 조치 필요 카드를 클릭하면 목록이 4건으로 좁혀진다
    const actionCard = screen.getAllByText('조치 필요')[0];
    click(actionCard);
    expect(await screen.findByText('4 / 101')).toBeTruthy();
  });

  it('참고 위험 신호 항목은 위반 확정과 구분해 표시한다', async () => {
    // relatedRiskDetected=true 이지만 NEEDS_REVIEW가 아닌 항목(참고 신호)은
    // "위반 확정"이 아니라 "참고 위험 신호"로 표기한다.
    renderPage();
    const input = await screen.findByPlaceholderText('항목 코드 또는 항목명 검색');
    typeInto(input, '2.5.1'); // REFERENCE_ONLY + risk=true → 참고 신호
    const table = screen.getByRole('table');
    expect(within(table).getByText('참고 위험 신호')).toBeTruthy();
    expect(within(table).queryByText('위반 확정')).toBeNull();
  });

  it('우선 확인 항목은 NONE 범위를 기본 제외한다(13건)', async () => {
    // 하단 "우선 확인" 섹션은 카드('조치 필요' 4건)와 층위가 다르다.
    // 담당자가 살펴볼 항목 전체(검토 필요 + 근거 부족)로, "위반 건수"가 아니다.
    renderPage();
    const heading = await screen.findByText('추가 확인이 필요한 자동 분석 항목');
    const section = heading.closest('section')!;
    expect(within(section).getByText('13')).toBeTruthy();
    // 최우선은 FULL + 위험탐지 항목
    expect(within(section).getAllByText(/2\.5\.5/)[0]).toBeTruthy();
  });

  it('토글하면 자동 판정 대상이 아닌 항목까지 포함한다(100건)', async () => {
    renderPage();
    const heading = await screen.findByText('추가 확인이 필요한 자동 분석 항목');
    const section = heading.closest('section')!;
    click(within(section).getByRole('checkbox'));
    expect(within(section).getByText('100')).toBeTruthy();
  });

  it('NONE 항목 상세에는 "자동 판정 대상 아님" 안내를 보여준다', async () => {
    renderPage();
    await openManualItemDetail('1.1.1'); // coverage=NONE
    expect(await screen.findByText('자동 판정 대상 아님')).toBeTruthy();
    expect(screen.getByText(/IaC 코드로 확인할 수 있는 통제가 아니어서/)).toBeTruthy();
  });

  it('NONE 항목 상세에는 빈 섹션("증적"·"담당자 확인 항목")을 숨긴다', async () => {
    // 자동 판정 대상이 아닌 항목은 두 목록이 비어 있는 것이 정상이므로,
    // "없습니다" 문구 대신 섹션 자체를 노출하지 않는다.
    renderPage();
    await openManualItemDetail('1.1.1'); // coverage=NONE
    await screen.findByText('자동 판정 대상 아님');

    // Drawer 내부 기준으로 검사 — "증적"은 테이블 헤더에도 있어 화면 전체 검사 시 오탐.
    const drawer = within(screen.getByRole('dialog'));
    expect(drawer.queryByText('증적')).toBeNull();
    expect(drawer.queryByText('담당자 확인 항목')).toBeNull();
    expect(drawer.queryByText(/정의된 담당자 확인 항목이 없습니다/)).toBeNull();
    expect(drawer.queryByText(/필요 증적이 없습니다/)).toBeNull();
  });

  it('NONE 항목 상세에는 "개선 권고" 섹션을 숨긴다', async () => {
    renderPage();
    await openManualItemDetail('1.1.1');
    await screen.findByText('자동 판정 대상 아님');

    const drawer = within(screen.getByRole('dialog'));
    expect(drawer.queryByText('개선 권고')).toBeNull();
    expect(drawer.queryByText(/코드는 자동 수정하지 않습니다/)).toBeNull();
  });

  it('점검항목이 채워진 항목은 두 섹션을 정상 노출한다', async () => {
    // hideWhenEmpty는 "비었을 때만" 숨기므로, 값이 있으면 그대로 보여야 한다.
    renderPage();
    const input = await screen.findByPlaceholderText('항목 코드 또는 항목명 검색');
    typeInto(input, '2.5.5'); // FULL — manualCheckpoints·requiredEvidence 채워짐
    click(screen.getAllByText('상세 →')[0]);

    // Drawer(role=dialog) 내부로 범위 제한 — "증적"은 테이블 헤더에도 있어 중복되므로.
    const drawer = within(await screen.findByRole('dialog'));
    expect(drawer.getByText('담당자 확인 항목')).toBeTruthy();
    expect(drawer.getByText('증적')).toBeTruthy();
  });

  it('입력 부족 항목에는 "수동 확인 필요 — 입력 부족" 안내를 보여준다', async () => {
    renderPage();
    const input = await screen.findByPlaceholderText('항목 코드 또는 항목명 검색');
    typeInto(input, '2.5.6'); // FULL + inputState=MISSING
    click(screen.getAllByText('상세 →')[0]);
    expect(await screen.findByText('수동 확인 필요 — 입력 부족')).toBeTruthy();
  });

  it('참고 증적 항목에는 "부분 자동 확인" 안내를 보여준다', async () => {
    renderPage();
    const input = await screen.findByPlaceholderText('항목 코드 또는 항목명 검색');
    typeInto(input, '2.5.1'); // REFERENCE_ONLY + AVAILABLE
    click(screen.getAllByText('상세 →')[0]);
    expect(await screen.findByText('수동 확인 필요 — 부분 자동 확인')).toBeTruthy();
  });

  it('충족 항목에는 증적 부족 안내를 보여주지 않는다', async () => {
    renderPage();
    const input = await screen.findByPlaceholderText('항목 코드 또는 항목명 검색');
    typeInto(input, '2.6.3'); // SATISFIED
    click(screen.getAllByText('상세 →')[0]);
    expect(await screen.findByText('판정 이유')).toBeTruthy();
    expect(screen.queryByText('자동 판정 대상 아님')).toBeNull();
    expect(screen.queryByText(/수동 확인 필요/)).toBeNull();
  });

  it('내보내기 드롭다운은 PDF 다운로드를 선택하면 메뉴를 닫는다', async () => {
    renderPage();
    click(await screen.findByText('보고서 내보내기'));
    click(await screen.findByRole('menuitem', { name: /PDF 다운로드/ }));
    // exportIsmsPReport는 모듈 목으로 대체되어 즉시 resolve — mutateAsync 완료 후
    // handleSelect()가 setOpen(false)를 호출하므로, 메뉴가 비동기로 사라질 때까지 기다린다.
    await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
  });

  it('내보내기 드롭다운은 Esc로 닫히고 트리거 버튼으로 포커스가 돌아간다', async () => {
    renderPage();
    const trigger = await screen.findByText('보고서 내보내기');
    click(trigger);
    const menu = await screen.findByRole('menu', { name: '보고서 내보내기 형식' });
    fireEvent.keyDown(menu, { key: 'Escape' });
    expect(screen.queryByRole('menu')).toBeNull();
    expect(trigger.closest('button')).toBe(document.activeElement);
  });

  it('내보내기 드롭다운은 CSV를 선택하면 메뉴를 닫는다', async () => {
    renderPage();
    click(await screen.findByText('보고서 내보내기'));
    click(await screen.findByRole('menuitem', { name: /CSV/ }));
    // exportIsmsPReport는 모듈 목으로 대체되어 즉시 resolve — mutateAsync 완료 후
    // handleSelect()가 setOpen(false)를 호출하므로, 메뉴가 비동기로 사라질 때까지 기다린다.
    await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
  });
});
