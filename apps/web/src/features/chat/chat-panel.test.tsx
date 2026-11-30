import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, afterEach, expect, it, vi } from 'vitest';
import { ChatPanel } from './chat-panel';
import { useChatStore } from './chat-store';

const request = vi.fn();
function mount() {
  render(<MemoryRouter initialEntries={['/analysis/ana_test/threats']}><Routes><Route path="/analysis/:id/threats" element={<ChatPanel />} /></Routes></MemoryRouter>);
}
beforeEach(() => {
  request.mockReset();
  vi.stubGlobal('fetch', request);
  HTMLElement.prototype.scrollIntoView = vi.fn();
  useChatStore.setState({ isOpen: true, level: 'NORMAL' });
});
afterEach(() => vi.unstubAllGlobals());

it('keeps suggested questions editable and preserves the reading-level control', () => {
  mount();
  const suggestion = '전체 관리자 권한이 왜 위험한가요?';
  fireEvent.click(screen.getByRole('button', { name: suggestion }));
  expect((screen.getByRole('textbox', { name: '보안 분석 질문' }) as HTMLTextAreaElement).value).toBe(suggestion);
  fireEvent.click(screen.getByRole('button', { name: '쉬운 설명 끔' }));
  expect(useChatStore.getState().level).toBe('EASY');
  expect(screen.getByRole('button', { name: '쉬운 설명 켬' }).getAttribute('aria-pressed')).toBe('true');
  expect(request).not.toHaveBeenCalled();
});

it('sends a question with its analysis context, renders the answer and resets the conversation', async () => {
  request.mockImplementation(async (url: string) => {
    if (url === '/v1/auth/session') return { ok: true, json: async () => ({ csrfToken: 'test-csrf' }) };
    if (url.endsWith('/stream')) return { ok: false };
    return { ok: true, json: async () => ({ answer: '현재 분석에서 확인한 권한 관계입니다.', status: 'LLM', sources: [] }) };
  });
  mount();
  fireEvent.change(screen.getByRole('textbox', { name: '보안 분석 질문' }), { target: { value: '이 권한의 근거를 알려주세요' } });
  fireEvent.click(screen.getByRole('button', { name: '질문 전송' }));
  await screen.findByText('현재 분석에서 확인한 권한 관계입니다.');
  const post = request.mock.calls.find(([url]) => url === '/v1/analyses/ana_test/chat');
  expect(post).toBeTruthy();
  expect(JSON.parse(post![1].body)).toMatchObject({ question: '이 권한의 근거를 알려주세요', level: 'NORMAL' });
  const previousId = useChatStore.getState().conversationId;
  await waitFor(() => expect((screen.getByRole('button', { name: '새 대화' }) as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(screen.getByRole('button', { name: '새 대화' }));
  expect(useChatStore.getState().conversationId).not.toBe(previousId);
  expect(screen.queryByText('현재 분석에서 확인한 권한 관계입니다.')).toBeNull();
});
