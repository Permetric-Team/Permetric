import { create } from 'zustand';

/**
 * `conversationId` 가 이 스토어에 있는 이유(ADR D-28 v5 §12).
 *
 * v1 에는 대화 식별자 자체가 없었다. 그래서 "그거 어떻게 고쳐?" 같은 후속
 * 질문이 매번 맥락 없는 첫 질문으로 처리됐다. 서버는 이 값을 워커 세션 키로
 * 써서 직전 턴의 대상(focus)을 기억한다.
 *
 * 패널을 닫았다 열어도 유지된다 — 사용자는 그것을 같은 대화로 인식한다.
 * 맥락을 끊고 싶으면 `resetConversation()`(= "새 대화")을 쓴다.
 */
export type ReadingLevel = 'EASY' | 'NORMAL' | 'EXPERT';

type ChatState = {
  isOpen: boolean;
  width: number;
  conversationId: string;
  level: ReadingLevel;

  open: () => void;
  close: () => void;
  toggle: () => void;
  setWidth: (width: number) => void;
  setLevel: (level: ReadingLevel) => void;
  resetConversation: () => void;
};

const MIN_WIDTH = 360;
const MAX_WIDTH = 560;
const DEFAULT_WIDTH = 420;

/**
 * 서버 DTO 가 `@IsUUID()` 를 요구하므로 UUID v4 형식이어야 한다.
 * `crypto.randomUUID` 는 보안 컨텍스트(https·localhost)에서만 있으므로
 * 없을 때를 대비한다.
 */
function makeConversationId(): string {
  const globalCrypto =
    typeof crypto !== 'undefined' ? crypto : undefined;

  if (globalCrypto?.randomUUID) {
    return globalCrypto.randomUUID();
  }

  const bytes = new Uint8Array(16);

  if (globalCrypto?.getRandomValues) {
    globalCrypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }

  // RFC 4122 v4 표식
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;

  const hex = Array.from(bytes, (byte) =>
    byte.toString(16).padStart(2, '0'),
  ).join('');

  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20),
  ].join('-');
}

export const useChatStore = create<ChatState>((set) => ({
  isOpen: false,
  width: DEFAULT_WIDTH,
  conversationId: makeConversationId(),
  level: 'NORMAL',

  open: () => {
    set({
      isOpen: true,
    });
  },

  close: () => {
    set({
      isOpen: false,
    });
  },

  toggle: () => {
    set((state) => ({
      isOpen: !state.isOpen,
    }));
  },

  setWidth: (width: number) => {
    const clampedWidth = Math.min(
      MAX_WIDTH,
      Math.max(MIN_WIDTH, width),
    );

    set({
      width: clampedWidth,
    });
  },

  setLevel: (level: ReadingLevel) => {
    set({
      level,
    });
  },

  /** 맥락을 끊는다. 서버 세션은 새 ID 를 받는 순간부터 빈 상태로 시작한다. */
  resetConversation: () => {
    set({
      conversationId: makeConversationId(),
    });
  },
}));
