import {
  FormEvent,
  KeyboardEvent as ReactKeyboardEvent,
  useEffect,
  useRef,
  useState,
} from 'react';
import {
  useNavigate,
  useParams,
} from 'react-router-dom';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { NativeIcon } from '../../shared/ui/native-icon';
import { useChatStore } from './chat-store';
import type { Staleness } from '../../shared/hooks/use-analysis-results';
import { freshnessNoteOf } from './freshness';

/**
 * v5 는 `NO_CONTEXT` 를 없앴다(ADR D-28 v5 §2).
 * "근거를 찾지 못했습니다"로 끝나는 막다른 골목이 없기 때문이다 —
 * 최소한 분석 요약(L6)은 항상 반환된다. 대신 차단 사유가 있는
 * `BLOCKED` 가 새로 생겼다. 예전 값은 이전 응답 캐시 호환을 위해 남긴다.
 */
type ChatStatus =
  | 'LLM'
  | 'FALLBACK'
  | 'BLOCKED'
  | 'NO_CONTEXT';

type ChatSource = {
  source: string;
  id: string;
  title: string;
  /** 전수조사 결과인가. false 면 "없다"는 결론의 근거가 될 수 없다. */
  exhaustive?: boolean;
};

type ChatClaim = {
  kind: 'FACT' | 'ABSENCE' | 'GENERAL' | 'META';
  text: string;
  evidenceIds: string[];
  absenceType?: 'CONFIRMED' | 'UNKNOWN' | null;
};

type ChatTrust = {
  hr: number;
  degraded: number;
  toolCalls: number;
  citedCount?: number;
  notes?: string[];
};

type ChatResolution = {
  question: string;
  rewritten: string;
  isFollowUp: boolean;
  ambiguous: boolean;
  resolvedReferences: Array<{
    surface: string;
    resolved: string;
  }>;
};

type ChatResponse = {
  answer: string;
  status: ChatStatus;
  sources: ChatSource[];
  claims?: ChatClaim[];
  suggestions?: string[];
  trust?: ChatTrust;
  resolution?: ChatResolution | null;
  blocked?: {
    code: string;
    reasonKo: string;
    alternativeKo: string;
  } | null;
  /**
   * 이 답변의 근거가 언제 것인가. 답변은 저장된 분석 결과만 보고 만들어지므로
   * 그 사이 레포가 바뀌었으면 답도 옛것이다.
   */
  staleness?: Staleness | null;
};

type ChatMessage =
  | {
      id: string;
      role: 'user';
      content: string;
    }
  | {
      id: string;
      role: 'assistant';
      content: string;
      status: ChatStatus;
      sources: ChatSource[];
      /** 지시대명사를 무엇으로 읽었는지. 오해를 즉시 교정하도록 노출한다. */
      resolvedAs?: string;
      /**
       * 근거가 최신이 아니거나 최신인지 확인하지 못했을 때의 안내.
       *
       * 예전에는 결과 화면에만 배너가 있었다. 채팅은 오래된 분석으로
       * 태연히 답했고, 사용자는 지금 상태를 물었는데 옛날 답을 받았다.
       */
      freshnessNote?: string;
    };

const SUGGESTIONS = [
  '전체 관리자 권한이 왜 위험한가요?',
  '신뢰 정책 공개가 왜 위험한가요?',
  'ISMS-P에서 조치가 필요한 항목을 설명해주세요',
];

/** 워커가 흘리는 진행 이벤트 이름. */
type StreamEventName =
  | 'resolved'
  | 'tool_start'
  | 'deterministic'
  | 'claim'
  | 'done'
  | 'error';

function makeMessageId() {
  return `${Date.now()}-${Math.random()
    .toString(36)
    .slice(2)}`;
}

/**
 * SSE 로 답변을 받는다. 성공하면 최종 응답을, 스트리밍이 불가하면 `null` 을
 * 돌려준다(호출부가 일반 POST 로 되돌린다).
 *
 * `@Sse()` 는 GET 전용이라 EventSource 를 쓸 수 없다 — 질문 본문을 실어야
 * 하므로 POST + ReadableStream 으로 직접 파싱한다.
 */
async function streamAnswer(
  analysisId: string,
  csrfToken: string,
  body: string,
  onProgress: (
    label: string,
  ) => void,
): Promise<ChatResponse | null> {
  let response: Response;

  try {
    response = await fetch(
      `/v1/analyses/${encodeURIComponent(
        analysisId,
      )}/chat/stream`,
      {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type':
            'application/json',
          Accept:
            'text/event-stream',
          'X-CSRF-Token':
            csrfToken,
        },
        body,
      },
    );
  } catch {
    return null;
  }

  const reader =
    response.ok
    && response.body
      ? response.body.getReader()
      : null;

  if (!reader) {
    return null;
  }

  const decoder =
    new TextDecoder('utf-8');

  let buffer = '';
  let result:
    ChatResponse | null = null;
  let failure:
    string | null = null;

  const handleFrame = (
    frame: string,
  ) => {
    let name:
      StreamEventName = 'claim';
    const dataLines: string[] =
      [];

    for (const line of frame.split(
      '\n',
    )) {
      if (
        line.startsWith('event:')
      ) {
        name = line
          .slice(6)
          .trim() as StreamEventName;
      } else if (
        line.startsWith('data:')
      ) {
        dataLines.push(
          line.slice(5).trim(),
        );
      }
    }

    if (!dataLines.length) {
      return;
    }

    let payload: unknown;

    try {
      payload = JSON.parse(
        dataLines.join('\n'),
      );
    } catch {
      return;
    }

    if (name === 'done') {
      result =
        payload as ChatResponse;
      return;
    }

    if (name === 'error') {
      const detail = (
        payload as {
          detail?: string;
        }
      ).detail;

      failure =
        detail
        || '답변 생성에 실패했습니다.';
      return;
    }

    const label = (
      payload as {
        labelKo?: string;
        label?: string;
      }
    );

    onProgress(
      label.labelKo
      || label.label
      || progressLabel(name),
    );
  };

  // eslint-disable-next-line no-constant-condition
  while (true) {
    const chunk =
      await reader.read();

    if (chunk.done) {
      break;
    }

    buffer += decoder.decode(
      chunk.value,
      { stream: true },
    );

    let split =
      buffer.indexOf('\n\n');

    while (split !== -1) {
      handleFrame(
        buffer.slice(0, split),
      );

      buffer = buffer.slice(
        split + 2,
      );

      split =
        buffer.indexOf('\n\n');
    }
  }

  if (buffer.trim()) {
    handleFrame(buffer);
  }

  if (failure) {
    throw new Error(failure);
  }

  return result;
}

function progressLabel(
  name: StreamEventName,
) {
  switch (name) {
    case 'resolved':
      return '질문을 해석하는 중…';

    case 'tool_start':
      return '분석 결과를 조회하는 중…';

    case 'deterministic':
      return '근거를 정리하는 중…';

    default:
      return '답변을 작성하는 중…';
  }
}

function statusLabel(
  status: ChatStatus,
) {
  switch (status) {
    case 'LLM':
      return 'AI 답변';

    case 'NO_CONTEXT':
      return '관련 근거 없음';

    case 'BLOCKED':
      return '처리하지 않음';

    case 'FALLBACK':
      return '제한된 답변';

    default:
      return status;
  }
}

function statusClassName(
  status: ChatStatus,
) {
  switch (status) {
    case 'LLM':
      return 'bg-emerald-50 text-emerald-800 border border-emerald-300';

    case 'NO_CONTEXT':
      return 'bg-amber-50 text-amber-800 border border-dashed border-amber-400';

    case 'BLOCKED':
      return 'bg-red-50 text-red-700 border border-red-300';

    case 'FALLBACK':
      return 'bg-slate-100 text-slate-600 border border-slate-300';

    default:
      return 'bg-slate-100 text-slate-600 border border-slate-300';
  }
}

function assistantCardClassName(
  status: ChatStatus,
) {
  switch (status) {
    case 'NO_CONTEXT':
      return (
        'border-amber-300 '
        + 'bg-amber-50/40'
      );

    case 'BLOCKED':
      return (
        'border-red-300 '
        + 'bg-red-50/40'
      );

    case 'FALLBACK':
      return (
        'border-slate-300 '
        + 'bg-slate-50/40'
      );

    case 'LLM':
    default:
      return (
        'border-slate-200 '
        + 'bg-white'
      );
  }
}

function sourceLabel(
  source: string,
) {
  switch (source) {
    case 'threats':
      return '위협';

    case 'evidence':
      return '증적';

    case 'graph':
      return '그래프';

    case 'unused-permission':
      return '미사용 권한';

    case 'ismsp':
      return 'ISMS-P';

    default:
      return source;
  }
}

function sourcePath(
  analysisId: string,
  source: ChatSource,
) {
  const encodedAnalysisId =
    encodeURIComponent(
      analysisId,
    );

  const encodedSourceId =
    encodeURIComponent(
      source.id,
    );

  switch (source.source) {
    case 'threats':
      return (
        `/analysis/${encodedAnalysisId}/threats`
        + `?highlight=${encodedSourceId}`
      );

    case 'evidence':
      return (
        `/analysis/${encodedAnalysisId}/evidence`
        + `?highlight=${encodedSourceId}`
      );

    case 'ismsp':
      return (
        `/analysis/${encodedAnalysisId}/isms-p`
        + `?highlight=${encodedSourceId}`
      );

    case 'graph':
      return (
        `/analysis/${encodedAnalysisId}/graph`
      );

    case 'unused-permission':
      return (
        `/analysis/${encodedAnalysisId}/unused`
      );

    default:
      return null;
  }
}

export function ChatPanel() {
  const { id } =
    useParams<{
      id: string;
    }>();

  const navigate = useNavigate();

  const isOpen = useChatStore(
    (state) => state.isOpen,
  );

  const width = useChatStore(
    (state) => state.width,
  );

  const close = useChatStore(
    (state) => state.close,
  );

  const setWidth = useChatStore(
    (state) => state.setWidth,
  );

  const [
    question,
    setQuestion,
  ] = useState('');

  const [
    messages,
    setMessages,
  ] = useState<ChatMessage[]>(
    [],
  );

  const [
    isDragging,
    setIsDragging,
  ] = useState(false);

  const [
    isSending,
    setIsSending,
  ] = useState(false);

  const [
    requestError,
    setRequestError,
  ] = useState<string | null>(
    null,
  );

  /** 지금 무엇을 조사 중인지. SSE 진행 이벤트로 갱신된다. */
  const [
    progress,
    setProgress,
  ] = useState<string | null>(
    null,
  );

  const [
    suggestions,
    setSuggestions,
  ] = useState<string[]>(
    SUGGESTIONS,
  );

  const conversationId =
    useChatStore(
      (state) =>
        state.conversationId,
    );

  const level = useChatStore(
    (state) => state.level,
  );

  const setLevel = useChatStore(
    (state) => state.setLevel,
  );

  /** 스토어의 대화 ID 를 새로 발급한다. 아래 지역 함수가 감싼다. */
  const newConversationId =
    useChatStore(
      (state) =>
        state.resetConversation,
    );

  const textareaRef =
    useRef<HTMLTextAreaElement | null>(
      null,
    );

  const bottomRef =
    useRef<HTMLDivElement | null>(
      null,
    );

  useEffect(() => {
    if (!isOpen) {
      return;
    }

    const timer =
      window.setTimeout(() => {
        textareaRef.current?.focus();
      }, 150);

    return () => {
      window.clearTimeout(
        timer,
      );
    };
  }, [isOpen]);

  useEffect(() => {
    bottomRef.current
      ?.scrollIntoView({
        behavior: 'smooth',
      });
  }, [
    messages,
    isSending,
  ]);

  useEffect(() => {
    if (!isDragging) {
      return;
    }

    const handleMouseMove = (
      event: MouseEvent,
    ) => {
      setWidth(
        window.innerWidth
          - event.clientX,
      );
    };

    const handleMouseUp = () => {
      setIsDragging(false);
    };

    window.addEventListener(
      'mousemove',
      handleMouseMove,
    );

    window.addEventListener(
      'mouseup',
      handleMouseUp,
    );

    document.body.style.userSelect =
      'none';

    return () => {
      window.removeEventListener(
        'mousemove',
        handleMouseMove,
      );

      window.removeEventListener(
        'mouseup',
        handleMouseUp,
      );

      document.body.style.userSelect =
        '';
    };
  }, [
    isDragging,
    setWidth,
  ]);

  useEffect(() => {
    const handleEscape = (
      event:
        globalThis.KeyboardEvent,
    ) => {
      if (
        event.key === 'Escape'
        && isOpen
      ) {
        close();
      }
    };

    window.addEventListener(
      'keydown',
      handleEscape,
    );

    return () => {
      window.removeEventListener(
        'keydown',
        handleEscape,
      );
    };
  }, [
    close,
    isOpen,
  ]);

  function resetConversation() {
    if (isSending) {
      return;
    }

    setMessages([]);
    setQuestion('');
    setRequestError(null);

    // 화면만 비우면 **서버 쪽 대화 맥락은 남는다.** 새 ID 를 발급해야
    // 다음 질문이 이전 턴의 대상을 물려받지 않는다.
    newConversationId();
    setSuggestions(SUGGESTIONS);

    window.setTimeout(
      () => {
        textareaRef.current
          ?.focus();
      },
      0,
    );
  }

  async function sendQuestion() {
    const trimmedQuestion =
      question.trim();

    if (
      !trimmedQuestion
      || !id
      || isSending
    ) {
      return;
    }

    setRequestError(null);

    const userMessage:
      ChatMessage = {
        id: makeMessageId(),
        role: 'user',
        content:
          trimmedQuestion,
      };

    setMessages(
      (current) => [
        ...current,
        userMessage,
      ],
    );

    setQuestion('');
    setIsSending(true);

    try {
      const sessionResponse =
        await fetch(
          '/v1/auth/session',
          {
            method: 'GET',
            credentials:
              'include',
          },
        );

      if (
        !sessionResponse.ok
      ) {
        throw new Error(
          `세션 확인 실패 (${sessionResponse.status})`,
        );
      }

      const session =
        (await sessionResponse.json()) as {
          csrfToken?: string;
        };

      if (
        !session.csrfToken
      ) {
        throw new Error(
          'CSRF 토큰을 확인할 수 없습니다.',
        );
      }

      // v5 가 쓰는 필드를 **전부** 보낸다.
      // 서버의 ValidationPipe({whitelist:true})는 DTO에 없는 필드를 지우므로
      // 여기서 보내는 이름과 DTO 필드 이름이 정확히 일치해야 한다.
      const requestBody = JSON.stringify({
        question:
          trimmedQuestion,
        // 대화 이력 — 이게 있어야 "그거 어떻게 고쳐?" 가 해소된다.
        conversationId,
        level,
        viewContext: {
          route:
            window.location
              .pathname,
        },
      });

      const streamed =
        await streamAnswer(
          id,
          session.csrfToken,
          requestBody,
          setProgress,
        );

      if (streamed) {
        applyAnswer(streamed);
        return;
      }

      // 스트리밍이 불가한 환경(프록시 버퍼링 등)에서는 일반 POST 로 되돌린다.
      const response =
        await fetch(
          `/v1/analyses/${encodeURIComponent(
            id,
          )}/chat`,
          {
            method: 'POST',
            credentials:
              'include',
            headers: {
              'Content-Type':
                'application/json',
              'X-CSRF-Token':
                session.csrfToken,
            },
            body: requestBody,
          },
        );

      if (!response.ok) {
        let detail = '';

        try {
          const errorBody =
            (await response.json()) as {
              detail?: string;
              message?: string;
            };

          detail =
            errorBody.detail
            || errorBody.message
            || '';
        } catch {
          // JSON 응답이 아닌 경우
          // HTTP status를 이용해 처리한다.
        }

        throw new Error(
          detail
          || `질문 요청 실패 (${response.status})`,
        );
      }

      const data =
        (await response.json()) as ChatResponse;

      applyAnswer(data);
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : '질문 처리 중 오류가 발생했습니다.';

      setRequestError(
        message,
      );
    } finally {
      setIsSending(
        false,
      );

      setProgress(null);

      window.setTimeout(
        () => {
          textareaRef.current
            ?.focus();
        },
        0,
      );
    }
  }

  /** 최종 응답을 화면 상태로 옮긴다. 스트리밍/비스트리밍 공통 경로. */
  function applyAnswer(
    data: ChatResponse,
  ) {
    const references =
      data.resolution
        ?.resolvedReferences
      ?? [];

    const assistantMessage:
      ChatMessage = {
        id: makeMessageId(),
        role: 'assistant',
        content:
          data.answer
          || '답변을 생성하지 못했습니다.',
        status: data.status,
        sources:
          Array.isArray(
            data.sources,
          )
            ? data.sources
            : [],
        freshnessNote:
          freshnessNoteOf(
            data.staleness,
          ),
        resolvedAs:
          references.length > 0
            ? references
                .map(
                  (reference) =>
                    `${reference.surface} → ${reference.resolved}`,
                )
                .join(', ')
            : undefined,
      };

    setMessages(
      (current) => [
        ...current,
        assistantMessage,
      ],
    );

    // 서버가 다음 질문 후보를 주면 정적 목록 대신 그걸 쓴다.
    setSuggestions(
      Array.isArray(
        data.suggestions,
      )
      && data.suggestions.length
        ? data.suggestions
        : SUGGESTIONS,
    );
  }

  function handleSubmit(
    event:
      FormEvent<HTMLFormElement>,
  ) {
    event.preventDefault();

    void sendQuestion();
  }

  function handleQuestionKeyDown(
    event:
      ReactKeyboardEvent<
        HTMLTextAreaElement
      >,
  ) {
    if (
      event.key === 'Enter'
      && !event.shiftKey
    ) {
      event.preventDefault();

      void sendQuestion();
    }
  }

  if (!isOpen) {
    return null;
  }

  const shortAnalysisId =
    id
      ? id
          .replace(
            /^ana_/,
            '',
          )
          .slice(
            0,
            8,
          )
      : 'unknown';

  return (
    <aside
      role="complementary"
      aria-label="보안 분석 AI"
      className="pm-chat-panel fixed inset-y-0 right-0 z-50 flex flex-col border-l border-slate-900 bg-white"
      style={{
        width,
      }}
    >
      {/* 패널 너비 조절 */}
      <div
        role="separator"
        aria-orientation="vertical"
        className="absolute inset-y-0 left-0 w-1.5 cursor-col-resize hover:bg-slate-200"
        onMouseDown={() => {
          setIsDragging(
            true,
          );
        }}
      />

      {/* Header */}
      <header
        className="pm-chat-header flex shrink-0 items-center justify-between border-b border-slate-200 px-4 py-3"
      >
        <div
          className="flex items-center gap-2"
        >
          <div
            className="pm-chat-avatar"
          >
            <NativeIcon name="shield" />
          </div>

          <div>
            <div
              className="text-sm font-bold text-slate-900"
            >
              보안 어시스턴트
            </div>

            <div
              className="font-mono text-[10px] uppercase tracking-[0.14em] text-slate-400"
            >
              현재 분석 결과를 바탕으로 답변합니다
            </div>
          </div>
        </div>

        <div
          className="flex items-center gap-1"
        >
          <button
            type="button"
            onClick={
              resetConversation
            }
            disabled={
              isSending
              || messages.length === 0
            }
            title="새 대화"
            className="rounded-sm border border-slate-200 px-2 py-1 text-[11px] font-semibold text-slate-600 hover:border-slate-400 hover:text-slate-900 disabled:cursor-not-allowed disabled:border-slate-100 disabled:text-slate-300"
          >
            새 대화
          </button>

          <button
            type="button"
            onClick={close}
            aria-label="보안 분석 AI 닫기"
            title="닫기"
            className="rounded-md px-2 py-1 text-sm text-slate-400 hover:bg-slate-100 hover:text-slate-700"
          >
            <NativeIcon name="close" />
          </button>
        </div>
      </header>

      {/* Context */}
      <div
        className="pm-chat-context flex shrink-0 flex-wrap gap-2 border-b border-slate-200 bg-slate-50 px-4 py-2"
      >
        <span
          className="rounded-sm border border-indigo-300 bg-indigo-50 px-2 py-1 font-mono text-[11px] font-semibold text-indigo-800"
        >
          분석 #
          {shortAnalysisId}
        </span>

        <span
          title="대화형 RAG는 현재 analysisId의 전체 분석 결과를 컨텍스트로 사용합니다."
          className="cursor-default rounded-sm border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-500"
        >
          분석 범위 · 현재 분석 전체
        </span>

        {/*
          읽기 수준. 표시 문장만 바꾸며 **검증 결과는 바뀌지 않는다**
          (ADR D-28 v5 G-8: 검증은 canonicalText 로 한다).
        */}
        <button
          type="button"
          onClick={() => {
            setLevel(
              level === 'EASY'
                ? 'NORMAL'
                : 'EASY',
            );
          }}
          title="어려운 용어를 풀어서 설명합니다. 판정 내용은 바뀌지 않습니다."
          aria-pressed={level === 'EASY'}
          className={`
            rounded-sm
            border
            px-2
            py-1
            text-[11px]
            font-semibold
            ${
              level === 'EASY'
                ? 'border-emerald-400 bg-emerald-50 text-emerald-800'
                : 'border-slate-200 bg-white text-slate-500'
            }
          `}
        >
          {level === 'EASY'
            ? '쉬운 설명 켬'
            : '쉬운 설명 끔'}
        </button>

      </div>

      {/* Conversation */}
      <main
        className="pm-chat-conversation flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 py-4"
      >
        {messages.length === 0 && (
          <>
            <div
              className="pm-chat-intro"
            >
              <p
                className="font-semibold text-slate-900"
              >
                이 분석 결과에 대해
                무엇이든 물어보세요.
              </p>

              <p
                className="mt-1 text-xs leading-5 text-slate-500"
              >
                답변은 현재 분석의
                위협, 증적, 그래프,
                미사용 권한 및
                ISMS-P 근거를 기준으로
                생성합니다.
              </p>
            </div>

            <div
              className="font-mono text-[10px] font-bold uppercase tracking-[0.16em] text-slate-400"
            >
              추천 질문
            </div>

            {suggestions.map(
              (suggestion) => (
                <button
                  key={
                    suggestion
                  }
                  type="button"
                  onClick={() => {
                    setQuestion(
                      suggestion,
                    );

                    textareaRef.current
                      ?.focus();
                  }}
                  className="pm-chat-suggestion"
                >
                  <span>{suggestion}</span><NativeIcon name="right" />
                </button>
              ),
            )}
          </>
        )}

        {messages.map(
          (message) => {
            if (
              message.role
              === 'user'
            ) {
              return (
                <div
                  key={
                    message.id
                  }
                  className="flex justify-end"
                >
                  <div
                    className="pm-chat-user-bubble max-w-[88%] rounded-sm bg-slate-900 px-3.5 py-2.5 text-sm leading-6 text-slate-50"
                  >
                    {
                      message.content
                    }
                  </div>
                </div>
              );
            }

            return (
              <div
                key={
                  message.id
                }
                className={`
                  pm-chat-answer
                  rounded-sm
                  border
                  ${assistantCardClassName(
                    message.status,
                  )}
                `}
              >
                <div
                  className="flex items-center justify-between border-b border-slate-100 px-3 py-2"
                >
                  <span
                    className="text-xs font-bold text-slate-700"
                  >
                    보안 어시스턴트
                  </span>

                  <span
                    className={`
                      rounded-sm
                      px-2
                      py-0.5
                      text-[10px]
                      font-bold
                      ${statusClassName(
                        message.status,
                      )}
                    `}
                  >
                    {statusLabel(
                      message.status,
                    )}
                  </span>
                </div>

                {/*
                  "그거", "저 그래프" 를 무엇으로 읽었는지 보여준다.
                  잘못 읽었으면 사용자가 즉시 알아채고 고칠 수 있어야 한다.
                */}
                {message.resolvedAs && (
                  <div
                    className="mx-3 mt-2 rounded-md bg-slate-50 px-2 py-1 text-[11px] leading-5 text-slate-500"
                  >
                    이렇게 이해했어요 ·{' '}
                    {message.resolvedAs}
                  </div>
                )}

                {/*
                  근거가 언제 것인지. 오래됐거나 확인하지 못했을 때만 뜬다.
                  답변 **바로 아래**에 붙인다 — 결과 화면 맨 위 배너는
                  채팅을 열어놓은 사용자 눈에 들어오지 않는다.
                */}
                {message.freshnessNote && (
                  <div
                    className="mx-3 mt-2 rounded-md border border-amber-200 bg-amber-50 px-2 py-1 text-[11px] leading-5 text-amber-800"
                  >
                    {message.freshnessNote}
                  </div>
                )}

                {message.status
                  === 'NO_CONTEXT' && (
                  <div
                    className="mx-3 mt-3 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs leading-5 text-amber-800"
                  >
                    현재 분석 결과에서
                    질문과 직접 연결되는
                    근거를 찾지 못했습니다.
                    다른 표현으로 질문하거나
                    현재 분석에 존재하는
                    위험 항목을 질문해 주세요.
                  </div>
                )}

                {message.status
                  === 'FALLBACK' && (
                  <div
                    className="mx-3 mt-3 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs leading-5 text-slate-600"
                  >
                    AI 답변 생성이 제한되어
                    검색된 분석 근거 중심으로
                    결과를 표시합니다.
                  </div>
                )}

                <div className="px-3 py-3 text-sm leading-6 text-slate-700">
                  <ReactMarkdown
                    remarkPlugins={[remarkGfm]}
                    components={{
                      h1: ({ children }) => (
                        <h1 className="mb-2 mt-3 text-base font-bold text-slate-900 first:mt-0">
                          {children}
                        </h1>
                      ),
                      h2: ({ children }) => (
                        <h2 className="mb-2 mt-3 text-sm font-bold text-slate-900 first:mt-0">
                          {children}
                        </h2>
                      ),
                      h3: ({ children }) => (
                        <h3 className="mb-1.5 mt-3 text-sm font-bold text-slate-900 first:mt-0">
                          {children}
                        </h3>
                      ),
                      p: ({ children }) => (
                        <p className="mb-2 last:mb-0">{children}</p>
                      ),
                      ul: ({ children }) => (
                        <ul className="mb-2 list-disc space-y-1 pl-5 last:mb-0">{children}</ul>
                      ),
                      ol: ({ children }) => (
                        <ol className="mb-2 list-decimal space-y-1 pl-5 last:mb-0">{children}</ol>
                      ),
                      li: ({ children }) => <li>{children}</li>,
                      strong: ({ children }) => (
                        <strong className="font-bold text-slate-900">{children}</strong>
                      ),
                      code: ({ children }) => (
                        <code className="rounded-xs border border-slate-200 bg-slate-50 px-1 py-0.5 font-mono text-[0.9em] text-slate-800">
                          {children}
                        </code>
                      ),
                    }}
                  >
                    {message.content}
                  </ReactMarkdown>
                </div>

                {message.sources
                  .length > 0 && (
                  <div
                    className="border-t border-slate-100 bg-slate-50/70 px-3 py-3"
                  >
                    <div
                      className="mb-2 text-[10px] font-bold uppercase tracking-wide text-slate-400"
                    >
                      참고 근거
                    </div>

                    <div
                      className="flex flex-col gap-2"
                    >
                      {message.sources.map(
                        (
                          source,
                          index,
                        ) => {
                          const path =
                            id
                              ? sourcePath(
                                  id,
                                  source,
                                )
                              : null;

                          return (
                            <button
                              key={`${source.source}-${source.id}-${index}`}
                              type="button"
                              disabled={
                                !path
                              }
                              onClick={() => {
                                if (
                                  path
                                ) {
                                  navigate(
                                    path,
                                  );
                                }
                              }}
                              className="w-full rounded-sm border border-l-[3px] border-l-transparent border-slate-200 bg-white px-3 py-2 text-left transition-colors hover:border-l-slate-900 hover:bg-slate-50 disabled:cursor-default disabled:hover:border-l-transparent disabled:hover:bg-white"
                            >
                              <div
                                className="flex items-center gap-2"
                              >
                                <span
                                  className="rounded-xs border border-indigo-300 bg-indigo-50 px-1.5 py-0.5 font-mono text-[10px] font-bold text-indigo-800"
                                >
                                  근거{' '}
                                  {index
                                    + 1}
                                </span>

                                <span
                                  className="text-[10px] font-semibold text-slate-400"
                                >
                                  {sourceLabel(
                                    source.source,
                                  )}
                                </span>
                              </div>

                              <div
                                className="mt-1 text-xs font-semibold leading-5 text-slate-700"
                              >
                                {
                                  source.title
                                }
                              </div>

                              <div
                                className="mt-0.5 break-all font-mono text-[10px] text-slate-400"
                              >
                                {
                                  source.id
                                }
                              </div>

                              {path && (
                                <div
                                  className="mt-2 text-[10px] font-semibold text-indigo-700"
                                >
                                  해당 분석 화면에서
                                  보기 →
                                </div>
                              )}
                            </button>
                          );
                        },
                      )}
                    </div>
                  </div>
                )}
              </div>
            );
          },
        )}

        {isSending && (
          <div
            className="flex items-center gap-2 text-xs text-slate-500"
          >
            <span
              className="inline-block h-3 w-3 animate-spin border-2 border-slate-200 border-t-slate-900"
            />

            {progress
              || '분석 근거를 확인하고 답변을 생성하고 있습니다…'}
          </div>
        )}

        {requestError && (
          <div
            className="rounded-sm border border-red-300 bg-red-50 px-3 py-2 text-xs leading-5 text-red-700"
          >
            <strong>
              질문 처리 실패
            </strong>

            <br />

            {requestError}
          </div>
        )}

        <div
          ref={bottomRef}
        />
      </main>

      {/* Composer */}
      <footer
        className="pm-chat-composer shrink-0 border-t border-slate-200 bg-white px-4 pb-3 pt-3"
      >
        <form
          onSubmit={
            handleSubmit
          }
        >
          <div
            className="pm-chat-input flex items-end gap-2 rounded-sm border border-slate-300 bg-white px-3 py-2 transition-colors focus-within:border-slate-900"
          >
            <textarea
              ref={
                textareaRef
              }
              value={
                question
              }
              onChange={(
                event,
              ) => {
                setQuestion(
                  event.target
                    .value,
                );
              }}
              onKeyDown={
                handleQuestionKeyDown
              }
              rows={1}
              disabled={
                isSending
              }
              placeholder="분석 결과에 대해 질문하세요"
              aria-label="보안 분석 질문"
              className="max-h-28 min-h-7 flex-1 resize-none bg-transparent text-sm leading-5 text-slate-800 outline-none placeholder:text-slate-400 disabled:cursor-not-allowed"
            />

            <button
              type="submit"
              disabled={
                !question.trim()
                || isSending
                || !id
              }
              aria-label="질문 전송"
              title="질문 전송"
              className="flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-slate-900 text-sm font-bold text-white transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:bg-slate-200 disabled:text-slate-400"
            >
              <NativeIcon name="up" />
            </button>
          </div>
        </form>

        <div
          className="pm-chat-keyboard-hint"
        >
          <kbd>Enter</kbd> 전송 <span>·</span> <kbd>Shift + Enter</kbd> 줄바꿈
        </div>
      </footer>
    </aside>
  );
}