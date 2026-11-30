import { useEffect } from 'react';
import { useChatStore } from './chat-store';

/**
 * 보안 어시스턴트 런처 — 우하단 고정 FAB(표준 위치).
 *
 * 도면 어휘: 원형 말풍선이 아니라 **각진 인장(stamp)** 이다. 잉크 사각형이
 * 종이 위에 살짝 떠 있고(float), 주변으로 사각 파문(ping)이 퍼진다.
 */
export function ChatLauncher() {
  const isOpen = useChatStore(
    (state) => state.isOpen,
  );

  const toggle = useChatStore(
    (state) => state.toggle,
  );

  useEffect(() => {
    const handleKeyDown = (
      event: KeyboardEvent,
    ) => {
      if (
        (event.ctrlKey || event.metaKey)
        && event.key.toLowerCase() === 'i'
      ) {
        event.preventDefault();
        toggle();
      }
    };

    window.addEventListener(
      'keydown',
      handleKeyDown,
    );

    return () => {
      window.removeEventListener(
        'keydown',
        handleKeyDown,
      );
    };
  }, [toggle]);

  if (isOpen) {
    return null;
  }

  return (
    <div className="pm-chat-launcher fixed right-6 bottom-6 z-50 flex items-center gap-2.5 group">
      {/* 힌트 칩 — 도면 주석처럼 지시선 없이 옆에 붙는다 */}
      <span
        className="
          pm-chat-hint hidden sm:flex items-center gap-1.5
          border border-slate-200 bg-white
          px-2.5 py-1.5 rounded-sm
          font-mono text-[10px] tracking-[0.12em] uppercase text-slate-500
          transition-colors duration-150
          group-hover:border-slate-400 group-hover:text-slate-800
        "
      >
        <kbd className="font-mono">Ctrl</kbd>
        <span aria-hidden>+</span>
        <kbd className="font-mono">I</kbd>
        <span className="text-slate-300" aria-hidden>
          ·
        </span>
        AI에게 질문
      </span>

      <button
        type="button"
        onClick={toggle}
        aria-label="보안 분석 AI 열기"
        title="AI에게 질문 (Ctrl + I)"
        className="
          pm-chat-button relative flex h-14 w-14 items-center justify-center
          rounded-sm border border-slate-900 bg-slate-900 text-slate-50
          transition-colors duration-150
          hover:bg-slate-800
          focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900
        "
      >
        <svg
          className="relative w-6 h-6"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth={1.6}
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden
        >
          {/* 각진 말풍선 = 도면 주석 박스 */}
          <path d="M3.5 4.5h17v12h-9.5L6 21v-4.5H3.5z" />
          <path d="M8 9.5h8M8 12.5h5" />
        </svg>
      </button>
    </div>
  );
}
