/**
 * 분석 진행 화면 — **이미 끝난 분석을 다시 도는 것처럼 보이면 안 된다.**
 *
 * 무엇이 잘못됐었나:
 *   완료된 분석을 목록에서 다시 열면 "선택한 레포지토리의 IAM 권한 위험을
 *   분석하고 있습니다" 라는 머리말과 0% 진행바가 떴다. 실제로는 아무것도
 *   분석하지 않고 있었다.
 *
 *   원인은 두 개의 `useEffect` 가 같은 마운트에서 잇달아 돌았기 때문이다.
 *   완료 여부를 묻는 첫 effect 는 **비동기**라, 두 번째 effect 가 실행될 때
 *   `finished.current` 는 아직 false 였다. 그래서 끝난 분석에도 진행
 *   스트림(SSE)을 열어놓고 서버가 뭔가 보내주기를 기다렸다.
 *
 * 이 시험이 고정하는 것:
 *   ① 끝난 분석에는 스트림을 **열지 않는다** (서버 자원·오해 둘 다 막는다)
 *   ② 머리말이 실제 상태를 말한다
 *   ③ 확인이 끝나기 전에는 진행바를 그리지 않는다
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const apiClient = vi.fn();

vi.mock('../shared/api/client', () => ({
  apiClient: (...args: unknown[]) => apiClient(...args),
  ApiError: class extends Error {},
}));

// eslint-disable-next-line import/first
import { AnalyzingPage } from './analyzing';

/** 열린 스트림 주소를 기록한다. 열렸는지 자체가 검사 대상이다. */
const opened: string[] = [];

class FakeEventSource {
  static last: FakeEventSource | null = null;

  private readonly handlers = new Map<string, (e: unknown) => void>();

  constructor(public url: string) {
    opened.push(url);
    FakeEventSource.last = this;
  }

  addEventListener(name: string, fn: (e: unknown) => void) {
    this.handlers.set(name, fn);
  }

  /** 서버가 이벤트를 흘린 것처럼. */
  emit(name: string, data: unknown) {
    this.handlers.get(name)?.({ data: JSON.stringify(data) });
  }

  close() { /* noop */ }
}

let queryClient: QueryClient;

function renderPage() {
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={['/analyzing/ana_1']}>
        <Routes>
          <Route path="/analyzing/:id" element={<AnalyzingPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  opened.length = 0;
  FakeEventSource.last = null;
  apiClient.mockReset();
  queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  (globalThis as unknown as { EventSource: unknown }).EventSource = FakeEventSource;
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('AnalyzingPage', () => {
  it('이미 끝난 분석이면 진행 스트림을 열지 않는다', async () => {
    apiClient.mockResolvedValue({
      status: 'COMPLETED',
      mode: 'STATIC',
      summary: { confirmedCount: 5, potentialCount: 2, privEscPathCount: 1 },
    });

    renderPage();

    await waitFor(() => {
      expect(screen.getAllByText('분석 완료').length).toBeGreaterThan(0);
    });
    expect(opened).toEqual([]);
  });

  it('이미 끝난 분석에 "분석하고 있습니다" 라고 쓰지 않는다', async () => {
    apiClient.mockResolvedValue({
      status: 'COMPLETED',
      mode: 'STATIC',
      summary: {},
    });

    renderPage();

    await waitFor(() => {
      expect(screen.getAllByText('분석 완료').length).toBeGreaterThan(0);
    });
    expect(screen.queryByText(/분석하고 있습니다/)).toBeNull();
  });

  it('아직 진행 중이면 스트림을 연다', async () => {
    apiClient.mockResolvedValue({ status: 'RUNNING', mode: 'STATIC', summary: {} });

    renderPage();

    await waitFor(() => {
      expect(opened).toEqual(['/v1/analyses/ana_1/stream']);
    });
    expect(screen.getByText(/분석하고 있습니다/)).toBeTruthy();
  });

  it('완료 여부를 확인하는 동안에는 스트림도 진행바도 없다', async () => {
    // 응답이 오지 않는 상태 = 확인 중.
    apiClient.mockReturnValue(new Promise(() => {}));

    const { container } = renderPage();

    expect(screen.getByText('분석 결과 여는 중')).toBeTruthy();
    expect(opened).toEqual([]);
    expect(container.querySelector('.bg-indigo-500')).toBeNull();
  });

  it('실패한 분석에도 스트림을 열지 않는다', async () => {
    apiClient.mockResolvedValue({ status: 'FAILED', mode: 'STATIC', summary: {} });

    renderPage();

    await waitFor(() => {
      expect(screen.getAllByText('분석 실패').length).toBeGreaterThan(0);
    });
    expect(opened).toEqual([]);
  });

  it('분석이 끝나면 레포 목록 캐시를 낡은 것으로 표시한다', async () => {
    // 왜 필요한가: 목록의 "분석함/미분석" 배지는 사용자가 그 화면을 떠나
    // 있는 동안 바뀐다. 캐시를 그대로 두면 방금 분석한 레포가 여전히
    // "미분석" 으로 보이고, 새로고침(F5)을 눌러야만 맞았다.
    apiClient.mockResolvedValue({ status: 'RUNNING', mode: 'STATIC', summary: {} });

    renderPage();
    await waitFor(() => expect(FakeEventSource.last).not.toBeNull());

    // 목록을 한 번 받아 캐시에 넣어둔다.
    queryClient.setQueryData(['repositories', 'updatedAt', ''], { items: [] });
    expect(
      queryClient.getQueryState(['repositories', 'updatedAt', ''])?.isInvalidated,
    ).toBe(false);

    FakeEventSource.last!.emit('done', {
      analysisId: 'ana_1',
      findingsCount: 3,
      summary: {},
    });

    await waitFor(() => {
      expect(
        queryClient.getQueryState(['repositories', 'updatedAt', ''])?.isInvalidated,
      ).toBe(true);
    });
  });
});
